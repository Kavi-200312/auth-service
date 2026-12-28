import { Injectable } from '@nestjs/common';
import { OAUTH_PROVIDER } from '../../../common/constants/auth.constants';
import { AppConfigService } from '../../../config/config.service';
import { GOOGLE_ISSUER_URL, GOOGLE_OIDC_SCOPES, OIDC_ID_TOKEN_ALG } from '../oidc.constants';
import type { OidcProviderConfig } from '../oidc.types';
import { BaseOidcProvider } from './base-oidc.provider';

@Injectable()
export class GoogleOidcProvider extends BaseOidcProvider {
  readonly provider = OAUTH_PROVIDER.GOOGLE;

  constructor(private readonly config: AppConfigService) {
    super();
  }

  protected getOidcConfig(): OidcProviderConfig {
    return {
      issuerUrl: GOOGLE_ISSUER_URL,
      scopes: GOOGLE_OIDC_SCOPES,
      clientId: this.config.googleClientId,
      clientSecret: this.config.googleClientSecret,
      redirectUri: this.config.googleRedirectUri,
      idTokenSignedResponseAlg: OIDC_ID_TOKEN_ALG,
    };
  }
}