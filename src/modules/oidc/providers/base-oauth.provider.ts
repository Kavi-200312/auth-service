import { generators } from 'openid-client';
import type { OAuthProvider } from '../../../common/constants/auth.constants';
import {
  OIDC_DEFAULT_DISPLAY_NAME,
  OIDC_DISPLAY_NAME_MAX_LENGTH,
} from '../oidc.constants';
import type {
  OidcAuthorizationRequest,
  OidcCodeExchangeInput,
  OidcIdentity,
  OidcPkceParams,
} from '../oidc.types';

export abstract class BaseOAuthProvider {
  abstract readonly provider: OAuthProvider;

  abstract isConfigured(): boolean;

  abstract getRedirectUri(): string;

  generatePkceParams(): OidcPkceParams {
    const state = generators.state();
    const nonce = generators.nonce();
    const codeVerifier = generators.codeVerifier();
    const codeChallenge = generators.codeChallenge(codeVerifier);
    return { state, nonce, codeVerifier, codeChallenge };
  }

  abstract buildAuthorizationUrl(params: OidcAuthorizationRequest): Promise<string>;

  abstract exchangeCode(input: OidcCodeExchangeInput): Promise<OidcIdentity>;

  protected deriveDisplayName(rawName: unknown, email: string): string {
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