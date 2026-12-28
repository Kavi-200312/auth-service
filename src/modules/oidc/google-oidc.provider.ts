import { Injectable, Logger } from '@nestjs/common';
import { custom, errors, generators, Issuer, type Client } from 'openid-client';
import { OAUTH_PROVIDER } from '../../common/constants/auth.constants';
import { ERROR_CODES } from '../../common/constants/error.constants';
import { AppException } from '../../common/errors/app.exception';
import { AppConfigService } from '../../config/config.service';
import {
  GOOGLE_ISSUER_URL,
  GOOGLE_OIDC_SCOPES,
  OIDC_DEFAULT_DISPLAY_NAME,
  OIDC_DISPLAY_NAME_MAX_LENGTH,
  OIDC_HTTP_TIMEOUT_MS,
  OIDC_ID_TOKEN_ALG,
  OIDC_PKCE_METHOD,
  OIDC_RESPONSE_TYPE,
} from './oidc.constants';
import type {
  OidcAuthorizationRequest,
  OidcCodeExchangeInput,
  OidcIdentity,
  OidcPkceParams,
} from './oidc.types';

@Injectable()
export class GoogleOidcProvider {
  private readonly logger = new Logger(GoogleOidcProvider.name);
  private clientPromise: Promise<Client> | null = null;

  constructor(private readonly config: AppConfigService) {}

  getRedirectUri(): string {
    const { googleClientId, googleClientSecret, googleRedirectUri } = this.config;
    if (!googleClientId || !googleClientSecret || !googleRedirectUri) {
      throw new AppException(
        ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
        'Google OIDC is not configured',
      );
    }
    return googleRedirectUri;
  }

  generatePkceParams(): OidcPkceParams {
    const state = generators.state();
    const nonce = generators.nonce();
    const codeVerifier = generators.codeVerifier();
    const codeChallenge = generators.codeChallenge(codeVerifier);
    return { state, nonce, codeVerifier, codeChallenge };
  }

  async buildAuthorizationUrl(params: OidcAuthorizationRequest): Promise<string> {
    const client = await this.getClient();
    return client.authorizationUrl({
      scope: GOOGLE_OIDC_SCOPES,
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
        { code: input.code, state: input.state },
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
          'Google ID token is missing required identity claims',
        );
      }

      return {
        provider: OAUTH_PROVIDER.GOOGLE,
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
        this.logger.warn(`Google OIDC callback verification rejected: ${error.name}`);
        throw new AppException(
          ERROR_CODES.ERR_OIDC_STATE_INVALID,
          'Google OIDC verification failed',
        );
      }
      const reason = error instanceof Error ? error.message : String(error);
      this.logger.error(`Google OIDC token exchange error: ${reason}`);
      throw new AppException(
        ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
        'Unable to complete Google OIDC verification',
      );
    }
  }

  private async getClient(): Promise<Client> {
    if (!this.clientPromise) {
      const clientId = this.config.googleClientId;
      const clientSecret = this.config.googleClientSecret;
      const redirectUri = this.getRedirectUri();
      if (!clientId || !clientSecret) {
        throw new AppException(
          ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
          'Google OIDC is not configured',
        );
      }

      this.clientPromise = this.discoverAndBuildClient(clientId, clientSecret, redirectUri).catch(
        (error: unknown) => {
          // Clear poisoned promise so transient discovery/network failures can recover.
          this.clientPromise = null;
          throw error;
        },
      );
    }

    return this.clientPromise;
  }

  private async discoverAndBuildClient(
    clientId: string,
    clientSecret: string,
    redirectUri: string,
  ): Promise<Client> {
    custom.setHttpOptionsDefaults({ timeout: OIDC_HTTP_TIMEOUT_MS });
    const issuer = await Issuer.discover(GOOGLE_ISSUER_URL);
    return new issuer.Client({
      client_id: clientId,
      client_secret: clientSecret,
      redirect_uris: [redirectUri],
      response_types: [OIDC_RESPONSE_TYPE],
      id_token_signed_response_alg: OIDC_ID_TOKEN_ALG,
    });
  }

  private deriveDisplayName(rawName: unknown, email: string): string {
    if (typeof rawName === 'string') {
      const trimmed = rawName.trim();
      if (trimmed.length > 0) {
        return trimmed.slice(0, OIDC_DISPLAY_NAME_MAX_LENGTH);
      }
    }
    const localPart = email.split('@')[0]?.trim() ?? '';
    return (localPart || OIDC_DEFAULT_DISPLAY_NAME).slice(0, OIDC_DISPLAY_NAME_MAX_LENGTH);
  }
}
