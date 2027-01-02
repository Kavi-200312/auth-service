import { Inject, Injectable, Optional } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { randomBytes } from 'crypto';
import {
  TOKEN_BYTES,
  USER_STATUS,
  type OAuthProvider,
} from '../../common/constants/auth.constants';
import { AUDIT_ACTIONS } from '../../common/constants/audit.constants';
import { ERROR_CODES } from '../../common/constants/error.constants';
import { AppException } from '../../common/errors/app.exception';
import { AppConfigService } from '../../config/config.service';
import { PrismaService } from '../../infrastructure/prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { OidcTransactionStore } from './oidc-transaction.store';
import { OIDC_SESSION_ISSUER } from './oidc.constants';
import { oidcCallbackQuerySchema } from './oidc.dto';
import { OidcRepository } from './oidc.repository';
import type {
  OAuthProviderInfo,
  OidcCallbackInput,
  OidcCallbackResult,
  OidcIdentity,
  OidcLinkedAccountView,
  OidcLinkOutcome,
  OidcSessionIssuer,
  OidcStartResult,
} from './oidc.types';
import { OAuthProviderRegistry } from './providers/oauth-provider.registry';

export { OIDC_SESSION_ISSUER } from './oidc.constants';
export type { OidcIssuedSession, OidcSessionIssuer } from './oidc.types';

@Injectable()
export class OidcService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly repository: OidcRepository,
    private readonly transactionStore: OidcTransactionStore,
    private readonly providerRegistry: OAuthProviderRegistry,
    private readonly config: AppConfigService,
    @Optional() @Inject(OIDC_SESSION_ISSUER) private readonly sessionIssuer?: OidcSessionIssuer,
    @Optional() private readonly auditService?: AuditService,
  ) {}

  listProviders(): readonly OAuthProviderInfo[] {
    return this.providerRegistry.listConfiguredProviders();
  }

  async startFlow(providerName: OAuthProvider): Promise<OidcStartResult> {
    const oauthProvider = this.providerRegistry.getOrThrow(providerName);
    const redirectUri = oauthProvider.getRedirectUri();
    const pkce = oauthProvider.generatePkceParams();
    const txnToken = randomBytes(TOKEN_BYTES.OIDC).toString('base64url');

    await this.transactionStore.save(
      providerName,
      pkce.state,
      pkce.nonce,
      pkce.codeVerifier,
      txnToken,
    );

    const authorizationUrl = await oauthProvider.buildAuthorizationUrl({
      state: pkce.state,
      nonce: pkce.nonce,
      codeChallenge: pkce.codeChallenge,
      redirectUri,
    });

    return { authorizationUrl, state: pkce.state, txnToken };
  }

  async handleCallback(
    providerName: OAuthProvider,
    input: OidcCallbackInput,
  ): Promise<OidcCallbackResult> {
    // Step 1: Resolve provider, validate callback query params, and atomically consume state + oidc_txn
    const oauthProvider = this.providerRegistry.getOrThrow(providerName);
    const parsedQuery = oidcCallbackQuerySchema.safeParse({
      code: input.code,
      state: input.state,
      iss: input.iss,
    });
    if (!parsedQuery.success) {
      throw new AppException(ERROR_CODES.ERR_OIDC_STATE_INVALID);
    }
    const { code, state, iss } = parsedQuery.data;
    const txnRecord = await this.transactionStore.consumeAndVerify(
      providerName,
      state,
      input.txnCookie,
    );

    // Step 2: Exchange authorization code with PKCE verifier and verify provider identity
    const redirectUri = oauthProvider.getRedirectUri();
    const rawIdentity = await oauthProvider.exchangeCode({
      code,
      state,
      ...(iss ? { iss } : {}),
      nonce: txnRecord.nonce,
      codeVerifier: txnRecord.codeVerifier,
      redirectUri,
    });
    if (rawIdentity.provider !== providerName) {
      throw new AppException(ERROR_CODES.ERR_OIDC_STATE_INVALID);
    }

    // Step 3: Normalize identity email before account lookup/linking
    const identity: OidcIdentity = {
      ...rawIdentity,
      email: rawIdentity.email.trim().toLowerCase(),
    };

    // Step 4: Atomically resolve existing link, link verified email, or create OAuth user
    const outcome = await this.prisma.runInTransaction((tx) =>
      this.resolveOrLinkIdentity(tx, identity),
    );

    // Step 5: Issue auth session cookies and emit audit events strictly outside the DB transaction
    const issuer = this.requireSessionIssuer();
    const session = await issuer.issueSessionCookies(
      outcome.userId,
      input.ipAddress,
      input.userAgent,
    );

    if (outcome.linked) {
      await this.auditService?.record({
        actorId: outcome.userId,
        targetId: outcome.userId,
        action: AUDIT_ACTIONS.OAUTH_LINKED,
        ipAddress: input.ipAddress,
        userAgent: input.userAgent,
        metadata: { provider: identity.provider, created: outcome.created },
      });
    }
    await this.auditService?.record({
      actorId: outcome.userId,
      targetId: outcome.userId,
      action: AUDIT_ACTIONS.OAUTH_LOGIN_SUCCESS,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      metadata: { provider: identity.provider },
    });

    return {
      redirectUrl: this.config.oidcSuccessRedirectUrl ?? this.config.appBaseUrl,
      session,
      ...outcome,
    };
  }

  async listLinkedAccounts(userId: string): Promise<readonly OidcLinkedAccountView[]> {
    return this.repository.listAccounts(userId);
  }

  async unlinkProvider(userId: string, provider: OAuthProvider): Promise<void> {
    await this.prisma.runInTransaction((tx) =>
      this.repository.unlinkAccount(tx, userId, provider),
    );
    await this.auditService?.record({
      actorId: userId,
      targetId: userId,
      action: AUDIT_ACTIONS.OAUTH_UNLINKED,
      metadata: { provider },
    });
  }

  private async resolveOrLinkIdentity(
    tx: Prisma.TransactionClient,
    identity: OidcIdentity,
  ): Promise<OidcLinkOutcome> {
    const existingLink = await this.repository.findOauthAccountWithUser(
      tx,
      identity.provider,
      identity.providerUserId,
    );
    if (existingLink) {
      if (existingLink.user.status === USER_STATUS.SUSPENDED) {
        throw new AppException(ERROR_CODES.ERR_ACCOUNT_SUSPENDED);
      }
      return { userId: existingLink.user.id, created: false, linked: false };
    }

    if (!identity.emailVerified) {
      // Block unverified claims before email lookup, creation, or linking (pre-hijack & oracle defense).
      throw new AppException(ERROR_CODES.ERR_OIDC_EMAIL_UNVERIFIED);
    }

    const existingUser = await this.repository.findUserByEmail(tx, identity.email);

    if (existingUser) {
      if (existingUser.status === USER_STATUS.SUSPENDED) {
        throw new AppException(ERROR_CODES.ERR_ACCOUNT_SUSPENDED);
      }
      await this.repository.linkOauthAccount(tx, existingUser.id, identity);
      return { userId: existingUser.id, created: false, linked: true };
    }

    const userId = await this.repository.createOidcUserWithAccount(tx, identity);
    return { userId, created: true, linked: true };
  }

  private requireSessionIssuer(): OidcSessionIssuer {
    if (!this.sessionIssuer) {
      throw new AppException(
        ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
        'OIDC session issuer is not configured',
      );
    }
    return this.sessionIssuer;
  }
}