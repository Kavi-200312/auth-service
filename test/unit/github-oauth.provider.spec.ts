import { OAUTH_PROVIDER } from '../../src/common/constants/auth.constants';
import { ERROR_CODES } from '../../src/common/constants/error.constants';
import type { AppConfigService } from '../../src/config/config.service';
import { GitHubOAuthProvider } from '../../src/modules/oidc/providers/github-oauth.provider';

function jsonResponse(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  } as Response;
}

describe('GitHubOAuthProvider', () => {
  const configuredConfig = {
    githubClientId: 'gh-client-id',
    githubClientSecret: 'gh-client-secret',
    githubRedirectUri: 'http://localhost:3000/api/v1/auth/oidc/github/callback',
  } as AppConfigService;

  const exchangeInput = {
    code: 'gh-code-123',
    state: 'gh-state-123',
    nonce: 'unused-for-oauth2',
    codeVerifier: 'gh-verifier-123',
    redirectUri: 'http://localhost:3000/api/v1/auth/oidc/github/callback',
  };

  let fetchSpy: jest.SpyInstance;

  beforeEach(() => {
    fetchSpy = jest.spyOn(global, 'fetch');
  });

  afterEach(() => {
    fetchSpy.mockRestore();
  });

  it('builds PKCE S256 authorization URL with read:user user:email scope', async () => {
    const provider = new GitHubOAuthProvider(configuredConfig);
    const rawUrl = await provider.buildAuthorizationUrl({
      state: 'state-abc',
      nonce: 'nonce-abc',
      codeChallenge: 'challenge-s256',
      redirectUri: 'http://localhost:3000/api/v1/auth/oidc/github/callback',
    });

    const url = new URL(rawUrl);
    expect(url.origin).toBe('https://github.com');
    expect(url.pathname).toBe('/login/oauth/authorize');
    expect(url.searchParams.get('client_id')).toBe('gh-client-id');
    expect(url.searchParams.get('scope')).toBe('read:user user:email');
    expect(url.searchParams.get('state')).toBe('state-abc');
    expect(url.searchParams.get('code_challenge')).toBe('challenge-s256');
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
  });

  it('prefers primary+verified email over secondary verified and unverified entries', async () => {
    fetchSpy
      .mockResolvedValueOnce(jsonResponse({ access_token: 'gho_token' }))
      .mockResolvedValueOnce(jsonResponse({ id: 42, login: 'octocat', name: 'The Octocat', email: null }))
      .mockResolvedValueOnce(
        jsonResponse([
          { email: 'unverified@example.com', primary: false, verified: false },
          { email: 'secondary@example.com', primary: false, verified: true },
          { email: 'Primary@Example.COM', primary: true, verified: true },
        ]),
      );

    const provider = new GitHubOAuthProvider(configuredConfig);
    const identity = await provider.exchangeCode(exchangeInput);

    expect(identity).toEqual({
      provider: OAUTH_PROVIDER.GITHUB,
      providerUserId: '42',
      email: 'primary@example.com',
      emailVerified: true,
      displayName: 'The Octocat',
    });
  });

  it('falls back to secondary verified email when primary email is unverified', async () => {
    fetchSpy
      .mockResolvedValueOnce(jsonResponse({ access_token: 'gho_token' }))
      .mockResolvedValueOnce(jsonResponse({ id: 99, login: 'dev', name: null, email: null }))
      .mockResolvedValueOnce(
        jsonResponse([
          { email: 'primary-unverified@example.com', primary: true, verified: false },
          { email: 'verified-backup@example.com', primary: false, verified: true },
        ]),
      );

    const provider = new GitHubOAuthProvider(configuredConfig);
    const identity = await provider.exchangeCode(exchangeInput);

    expect(identity).toEqual({
      provider: OAUTH_PROVIDER.GITHUB,
      providerUserId: '99',
      email: 'verified-backup@example.com',
      emailVerified: true,
      displayName: 'dev',
    });
  });

  it('returns emailVerified: false when no email is verified so OidcService blocks linking', async () => {
    fetchSpy
      .mockResolvedValueOnce(jsonResponse({ access_token: 'gho_token' }))
      .mockResolvedValueOnce(jsonResponse({ id: 100, login: 'unver', name: 'Unverified', email: null }))
      .mockResolvedValueOnce(
        jsonResponse([{ email: 'only@example.com', primary: true, verified: false }]),
      );

    const provider = new GitHubOAuthProvider(configuredConfig);
    const identity = await provider.exchangeCode(exchangeInput);

    expect(identity.email).toBe('only@example.com');
    expect(identity.emailVerified).toBe(false);
  });

  it('maps GitHub OAuth error payload and missing profile id to 401 ERR_OIDC_STATE_INVALID', async () => {
    const provider = new GitHubOAuthProvider(configuredConfig);

    fetchSpy.mockResolvedValueOnce(jsonResponse({ error: 'bad_verification_code' }));
    await expect(provider.exchangeCode(exchangeInput)).rejects.toMatchObject({
      code: ERROR_CODES.ERR_OIDC_STATE_INVALID,
    });

    fetchSpy
      .mockResolvedValueOnce(jsonResponse({ access_token: 'gho_token' }))
      .mockResolvedValueOnce(jsonResponse({ login: 'noid' }))
      .mockResolvedValueOnce(jsonResponse([]));
    await expect(provider.exchangeCode(exchangeInput)).rejects.toMatchObject({
      code: ERROR_CODES.ERR_OIDC_STATE_INVALID,
    });
  });

  it('maps upstream 5xx and network timeout to 503 ERR_SERVICE_UNAVAILABLE', async () => {
    const provider = new GitHubOAuthProvider(configuredConfig);

    fetchSpy.mockResolvedValueOnce(jsonResponse({ message: 'down' }, 502));
    await expect(provider.exchangeCode(exchangeInput)).rejects.toMatchObject({
      code: ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
    });

    fetchSpy.mockRejectedValueOnce(new Error('timeout'));
    await expect(provider.exchangeCode(exchangeInput)).rejects.toMatchObject({
      code: ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
    });
  });

  it('reports unconfigured state cleanly and throws 503 on getRedirectUri', () => {
    const provider = new GitHubOAuthProvider({
      githubClientId: undefined,
      githubClientSecret: undefined,
      githubRedirectUri: undefined,
    } as AppConfigService);

    expect(provider.isConfigured()).toBe(false);
    expect(() => provider.getRedirectUri()).toThrow(
      expect.objectContaining({ code: ERROR_CODES.ERR_SERVICE_UNAVAILABLE }),
    );
  });
});