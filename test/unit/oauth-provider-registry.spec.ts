import { OAUTH_PROVIDER } from '../../src/common/constants/auth.constants';
import { ERROR_CODES } from '../../src/common/constants/error.constants';
import type { BaseOAuthProvider } from '../../src/modules/oidc/providers/base-oauth.provider';
import { OAuthProviderRegistry } from '../../src/modules/oidc/providers/oauth-provider.registry';

function makeStubProvider(
  provider: 'google' | 'github',
  configured: boolean,
): BaseOAuthProvider {
  return {
    provider,
    isConfigured: () => configured,
    getRedirectUri: () => `http://localhost:3000/api/v1/auth/oidc/${provider}/callback`,
    generatePkceParams: jest.fn(),
    buildAuthorizationUrl: jest.fn(),
    exchangeCode: jest.fn(),
  } as unknown as BaseOAuthProvider;
}

describe('OAuthProviderRegistry', () => {
  it('registers multiple providers and returns them via getOrThrow', () => {
    const google = makeStubProvider(OAUTH_PROVIDER.GOOGLE, true);
    const github = makeStubProvider(OAUTH_PROVIDER.GITHUB, false);
    const registry = new OAuthProviderRegistry([google, github]);

    expect(registry.getOrThrow(OAUTH_PROVIDER.GOOGLE)).toBe(google);
    expect(registry.getOrThrow(OAUTH_PROVIDER.GITHUB)).toBe(github);
    expect(registry.listConfiguredProviders()).toEqual([
      { provider: OAUTH_PROVIDER.GOOGLE, enabled: true },
      { provider: OAUTH_PROVIDER.GITHUB, enabled: false },
    ]);
  });

  it('rejects duplicate provider registration at boot', () => {
    const first = makeStubProvider(OAUTH_PROVIDER.GOOGLE, true);
    const duplicate = makeStubProvider(OAUTH_PROVIDER.GOOGLE, false);

    expect(() => new OAuthProviderRegistry([first, duplicate])).toThrow(
      /Duplicate OAuth provider registered: google/,
    );
  });

  it('throws 404 ERR_NOT_FOUND for an unregistered provider', () => {
    const registry = new OAuthProviderRegistry([makeStubProvider(OAUTH_PROVIDER.GOOGLE, true)]);

    expect(() => registry.getOrThrow(OAUTH_PROVIDER.GITHUB)).toThrow(
      expect.objectContaining({ code: ERROR_CODES.ERR_NOT_FOUND }),
    );
  });
});