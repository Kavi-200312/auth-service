import { Logger } from '@nestjs/common';
import { custom, errors, Issuer, type Client } from 'openid-client';
import { ERROR_CODES } from '../../../common/constants/error.constants';
import { AppException } from '../../../common/errors/app.exception';
import {
  OIDC_HTTP_TIMEOUT_MS,
  OIDC_ID_TOKEN_ALG,
  OIDC_PKCE_METHOD,
  OIDC_RESPONSE_TYPE,
} from '../oidc.constants';
import type {
  OidcAuthorizationRequest,
  OidcCodeExchangeInput,
  OidcIdentity,
  OidcProviderConfig,
} from '../oidc.types';
import { BaseOAuthProvider } from './base-oauth.provider';

export abstract class BaseOidcProvider extends BaseOAuthProvider {
  protected readonly logger = new Logger(this.constructor.name);
  private clientPromise: Promise<Client> | null = null;

  protected abstract getOidcConfig(): OidcProviderConfig;

  isConfigured(): boolean {
    const { clientId, clientSecret, redirectUri } = this.getOidcConfig();
    return Boolean(clientId && clientSecret && redirectUri);
  }

  getRedirectUri(): string {
    const { clientId, clientSecret, redirectUri } = this.getOidcConfig();
    if (!clientId || !clientSecret || !redirectUri) {
      throw new AppException(
        ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
        `${this.provider} OIDC is not configured`,
      );
    }
    return redirectUri;
  }

  async buildAuthorizationUrl(params: OidcAuthorizationRequest): Promise<string> {
    const client = await this.getClient();
    const { scopes } = this.getOidcConfig();
    return client.authorizationUrl({
      scope: scopes,
      response_type: OIDC_RESPONSE_TYPE,
      redirect_uri: params.redirectUri,
      state: params.state,
      nonce: params.nonce,
      code_challenge: params.codeChallenge,
      code_challenge_method: OIDC_PKCE_METHOD,
    });
  }

  async exchangeCode(input: OidcCodeExchangeInput): Promise<OidcIdentity> {
    const client = await this.getClient();

    try {
      const tokenSet = await client.callback(
        input.redirectUri,
        {
          code: input.code,
          state: input.state,
          // Forward RFC 9207 `iss` parameter when provided (required by Google discovery metadata).
          ...(input.iss ? { iss: input.iss } : {}),
        },
        {
          state: input.state,
          nonce: input.nonce,
          code_verifier: input.codeVerifier,
          response_type: OIDC_RESPONSE_TYPE,
        },
      );
      const claims = tokenSet.claims();
      const email = typeof claims.email === 'string' ? claims.email.trim().toLowerCase() : '';
      if (!claims.sub || !email) {
        throw new AppException(
          ERROR_CODES.ERR_OIDC_STATE_INVALID,
          `${this.provider} ID token is missing required identity claims`,
        );
      }

      return {
        provider: this.provider,
        providerUserId: claims.sub,
        email,
        emailVerified: claims.email_verified === true,
        displayName: this.deriveDisplayName(claims.name, email),
      };
    } catch (error) {
      if (error instanceof AppException) {
        throw error;
      }
      if (error instanceof errors.OPError || error instanceof errors.RPError) {
        const detail = this.formatSafeOidcError(error);
        this.logger.warn(`${this.provider} OIDC callback verification rejected: ${detail}`);
        throw new AppException(
          ERROR_CODES.ERR_OIDC_STATE_INVALID,
          `${this.provider} OIDC verification failed`,
        );
      }
      const reason = error instanceof Error ? error.message : String(error);
      this.logger.error(`${this.provider} OIDC token exchange error: ${reason}`);
      throw new AppException(
        ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
        `Unable to complete ${this.provider} OIDC verification`,
      );
    }
  }

  private formatSafeOidcError(error: errors.OPError | errors.RPError): string {
    if (error instanceof errors.OPError) {
      const code = error.error ?? 'unknown';
      return error.error_description
        ? `${error.name} (${code}: ${error.error_description})`
        : `${error.name} (${code})`;
    }
    // Redact nonce/state values that openid-client may interpolate into RPError messages.
    const sanitized = error.message
      .replace(/expected\s+\S+,\s+got:\s+\S+/gi, 'expected [REDACTED], got: [REDACTED]');
    return `${error.name} (${sanitized})`;
  }

  private async getClient(): Promise<Client> {
    if (!this.clientPromise) {
      const oidcConfig = this.getOidcConfig();
      const redirectUri = this.getRedirectUri();
      if (!oidcConfig.clientId || !oidcConfig.clientSecret) {
        throw new AppException(
          ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
          `${this.provider} OIDC is not configured`,
        );
      }

      this.clientPromise = this.discoverAndBuildClient(
        oidcConfig.issuerUrl,
        oidcConfig.clientId,
        oidcConfig.clientSecret,
        redirectUri,
        oidcConfig.idTokenSignedResponseAlg ?? OIDC_ID_TOKEN_ALG,
      ).catch((error: unknown) => {
        // Clear poisoned promise so transient discovery/network failures can recover.
        this.clientPromise = null;
        throw error;
      });
    }

    return this.clientPromise;
  }

  private async discoverAndBuildClient(
    issuerUrl: string,
    clientId: string,
    clientSecret: string,
    redirectUri: string,
    idTokenSignedResponseAlg: string,
  ): Promise<Client> {
    custom.setHttpOptionsDefaults({ timeout: OIDC_HTTP_TIMEOUT_MS });
    const issuer = await Issuer.discover(issuerUrl);
    return new issuer.Client({
      client_id: clientId,
      client_secret: clientSecret,
      redirect_uris: [redirectUri],
      response_types: [OIDC_RESPONSE_TYPE],
      id_token_signed_response_alg: idTokenSignedResponseAlg,
    });
  }
}