import { Inject, Injectable, Optional } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { randomBytes } from 'crypto';
import {
  TOKEN_BYTES,
  USER_STATUS,
  type OAuthProvider,
} from '../../common/constants/auth.constants';
import { ERROR_CODES } from '../../common/constants/error.constants';
import { AppException } from '../../common/errors/app.exception';
import { AppConfigService } from '../../config/config.service';
import { PrismaService } from '../../infrastructure/prisma/prisma.service';
import { GoogleOidcProvider } from './google-oidc.provider';
import { OidcTransactionStore } from './oidc-transaction.store';
import { OIDC_SESSION_ISSUER } from './oidc.constants';
import { oidcCallbackQuerySchema } from './oidc.dto';
import { OidcRepository } from './oidc.repository';
import type {
  OidcCallbackInput,
  OidcCallbackResult,
  OidcIdentity,
  OidcLinkedAccountView,
  OidcLinkOutcome,
  OidcSessionIssuer,
  OidcStartResult,
} from './oidc.types';

export { OIDC_SESSION_ISSUER } from './oidc.constants';
export type { OidcIssuedSession, OidcSessionIssuer } from './oidc.types';

@Injectable()
export class OidcService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly repository: OidcRepository,
    private readonly transactionStore: OidcTransactionStore,
    private readonly googleProvider: GoogleOidcProvider,
    private readonly config: AppConfigService,
    @Optional() @Inject(OIDC_SESSION_ISSUER) private readonly sessionIssuer?: OidcSessionIssuer,
  ) {}

  async startGoogleFlow(): Promise<OidcStartResult> {
    const redirectUri = this.googleProvider.getRedirectUri();
    const pkce = this.googleProvider.generatePkceParams();
    const txnToken = randomBytes(TOKEN_BYTES.OIDC).toString('base64url');

    await this.transactionStore.save(pkce.state, pkce.nonce, pkce.codeVerifier, txnToken);

    const authorizationUrl = await this.googleProvider.buildAuthorizationUrl({
      state: pkce.state,
      nonce: pkce.nonce,
      codeChallenge: pkce.codeChallenge,
      redirectUri,
    });

    return { authorizationUrl, state: pkce.state, txnToken };
  }

  async handleGoogleCallback(input: OidcCallbackInput): Promise<OidcCallbackResult> {
    // Step 1: Validate callback parameters and atomically consume state + oidc_txn cookie
    const parsedQuery = oidcCallbackQuerySchema.safeParse({
      code: input.code,
      state: input.state,
    });
    if (!parsedQuery.success) {
      throw new AppException(ERROR_CODES.ERR_OIDC_STATE_INVALID);
    }
    const { code, state } = parsedQuery.data;
    const txnRecord = await this.transactionStore.consumeAndVerify(state, input.txnCookie);

    // Step 2: Exchange authorization code with PKCE verifier and verify ID token via JWKS
    const redirectUri = this.googleProvider.getRedirectUri();
    const rawIdentity = await this.googleProvider.exchangeCode({
      code,
      state,
      nonce: txnRecord.nonce,
      codeVerifier: txnRecord.codeVerifier,
      redirectUri,
    });

    // Step 3: Normalize identity email before account lookup/linking
    const identity: OidcIdentity = {
      ...rawIdentity,
      email: rawIdentity.email.trim().toLowerCase(),
    };

    // Step 4: Atomically resolve existing link, link verified email, or create OIDC user
    const outcome = await this.prisma.runInTransaction((tx) =>
      this.resolveOrLinkIdentity(tx, identity),
    );

    // Step 5: Issue auth session cookies outside the DB transaction
    const issuer = this.requireSessionIssuer();
    const session = await issuer.issueSessionCookies(
      outcome.userId,
      input.ipAddress,
      input.userAgent,
    );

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

    const existingUser = await this.repository.findUserByEmail(tx, identity.email);
    if (!identity.emailVerified) {
      // Block unverified claims before account creation or existing-email linking (pre-hijack defense).
      throw new AppException(ERROR_CODES.ERR_OIDC_EMAIL_UNVERIFIED);
    }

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
