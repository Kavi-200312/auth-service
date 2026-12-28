import { Inject, Injectable } from '@nestjs/common';
import type { OAuthProvider } from '../../../common/constants/auth.constants';
import { ERROR_CODES } from '../../../common/constants/error.constants';
import { AppException } from '../../../common/errors/app.exception';
import { OAUTH_PROVIDERS } from '../oidc.constants';
import type { OAuthProviderInfo } from '../oidc.types';
import type { BaseOAuthProvider } from './base-oauth.provider';

@Injectable()
export class OAuthProviderRegistry {
  private readonly providers = new Map<OAuthProvider, BaseOAuthProvider>();

  constructor(@Inject(OAUTH_PROVIDERS) registeredProviders: readonly BaseOAuthProvider[]) {
    for (const provider of registeredProviders) {
      if (this.providers.has(provider.provider)) {
        throw new Error(`Duplicate OAuth provider registered: ${provider.provider}`);
      }
      this.providers.set(provider.provider, provider);
    }
  }

  getOrThrow(provider: OAuthProvider): BaseOAuthProvider {
    const resolved = this.providers.get(provider);
    if (!resolved) {
      throw new AppException(
        ERROR_CODES.ERR_NOT_FOUND,
        `OAuth provider(${provider}) is not registered`,
      );
    }
    return resolved;
  }

  listConfiguredProviders(): readonly OAuthProviderInfo[] {
    return Array.from(this.providers.values()).map((provider) => ({
      provider: provider.provider,
      enabled: provider.isConfigured(),
    }));
  }
}