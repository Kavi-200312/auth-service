import { Injectable, Logger } from '@nestjs/common';
import { OAUTH_PROVIDER } from '../../../common/constants/auth.constants';
import { ERROR_CODES } from '../../../common/constants/error.constants';
import { AppException } from '../../../common/errors/app.exception';
import { AppConfigService } from '../../../config/config.service';
import {
  GITHUB_ACCEPT_HEADER,
  GITHUB_API_VERSION,
  GITHUB_AUTHORIZE_URL,
  GITHUB_EMAILS_URL,
  GITHUB_OAUTH_SCOPES,
  GITHUB_TOKEN_URL,
  GITHUB_USER_AGENT,
  GITHUB_USER_URL,
  OIDC_HTTP_TIMEOUT_MS,
  OIDC_PKCE_METHOD,
} from '../oidc.constants';
import type {
  GitHubEmailEntry,
  GitHubTokenResponse,
  GitHubUserProfile,
  OidcAuthorizationRequest,
  OidcCodeExchangeInput,
  OidcIdentity,
} from '../oidc.types';
import { BaseOAuthProvider } from './base-oauth.provider';

@Injectable()
export class GitHubOAuthProvider extends BaseOAuthProvider {
  readonly provider = OAUTH_PROVIDER.GITHUB;
  private readonly logger = new Logger(GitHubOAuthProvider.name);

  constructor(private readonly config: AppConfigService) {
    super();
  }

  isConfigured(): boolean {
    return Boolean(
      this.config.githubClientId &&
        this.config.githubClientSecret &&
        this.config.githubRedirectUri,
    );
  }

  getRedirectUri(): string {
    const { githubClientId, githubClientSecret, githubRedirectUri } = this.config;
    if (!githubClientId || !githubClientSecret || !githubRedirectUri) {
      throw new AppException(
        ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
        'GitHub OAuth is not configured',
      );
    }
    return githubRedirectUri;
  }

  async buildAuthorizationUrl(params: OidcAuthorizationRequest): Promise<string> {
    this.getRedirectUri();
    const url = new URL(GITHUB_AUTHORIZE_URL);
    url.searchParams.set('client_id', this.config.githubClientId!);
    url.searchParams.set('redirect_uri', params.redirectUri);
    url.searchParams.set('scope', GITHUB_OAUTH_SCOPES);
    url.searchParams.set('state', params.state);
    url.searchParams.set('code_challenge', params.codeChallenge);
    url.searchParams.set('code_challenge_method', OIDC_PKCE_METHOD);
    return url.toString();
  }

  async exchangeCode(input: OidcCodeExchangeInput): Promise<OidcIdentity> {
    const clientId = this.config.githubClientId;
    const clientSecret = this.config.githubClientSecret;
    if (!clientId || !clientSecret) {
      throw new AppException(
        ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
        'GitHub OAuth is not configured',
      );
    }

    const accessToken = await this.fetchAccessToken(clientId, clientSecret, input);
    const [profile, emails] = await Promise.all([
      this.fetchGitHubJson<GitHubUserProfile>(GITHUB_USER_URL, accessToken),
      this.fetchGitHubJson<readonly GitHubEmailEntry[]>(GITHUB_EMAILS_URL, accessToken),
    ]);

    if (typeof profile.id !== 'number' || !Number.isFinite(profile.id)) {
      throw new AppException(
        ERROR_CODES.ERR_OIDC_STATE_INVALID,
        'GitHub profile is missing required user id',
      );
    }

    const resolvedEmail = this.resolveEmail(profile, Array.isArray(emails) ? emails : []);
    if (!resolvedEmail) {
      throw new AppException(
        ERROR_CODES.ERR_OIDC_STATE_INVALID,
        'GitHub account does not expose an email address',
      );
    }

    return {
      provider: this.provider,
      providerUserId: String(profile.id),
      email: resolvedEmail.email,
      emailVerified: resolvedEmail.verified,
      displayName: this.deriveDisplayName(profile.name ?? profile.login, resolvedEmail.email),
    };
  }

  private async fetchAccessToken(
    clientId: string,
    clientSecret: string,
    input: OidcCodeExchangeInput,
  ): Promise<string> {
    let response: Response;
    try {
      response = await fetch(GITHUB_TOKEN_URL, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          'User-Agent': GITHUB_USER_AGENT,
        },
        body: JSON.stringify({
          client_id: clientId,
          client_secret: clientSecret,
          code: input.code,
          redirect_uri: input.redirectUri,
          code_verifier: input.codeVerifier,
        }),
        signal: AbortSignal.timeout(OIDC_HTTP_TIMEOUT_MS),
      });
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      this.logger.error(`GitHub token request failed: ${reason}`);
      throw new AppException(
        ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
        'Unable to reach GitHub OAuth service',
      );
    }

    if (response.status >= 500) {
      throw new AppException(
        ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
        'GitHub OAuth service temporarily unavailable',
      );
    }
    if (!response.ok) {
      throw new AppException(
        ERROR_CODES.ERR_OIDC_STATE_INVALID,
        'GitHub OAuth token exchange rejected',
      );
    }

    const payload = (await response.json()) as GitHubTokenResponse;
    if (payload.error || typeof payload.access_token !== 'string' || !payload.access_token) {
      this.logger.warn(`GitHub OAuth token error: ${payload.error ?? 'missing_access_token'}`);
      throw new AppException(
        ERROR_CODES.ERR_OIDC_STATE_INVALID,
        'GitHub OAuth verification failed',
      );
    }
    return payload.access_token;
  }

  private async fetchGitHubJson<T>(url: string, accessToken: string): Promise<T> {
    let response: Response;
    try {
      response = await fetch(url, {
        headers: {
          Authorization: `Bearer ${accessToken}`,
          Accept: GITHUB_ACCEPT_HEADER,
          'User-Agent': GITHUB_USER_AGENT,
          'X-GitHub-Api-Version': GITHUB_API_VERSION,
        },
        signal: AbortSignal.timeout(OIDC_HTTP_TIMEOUT_MS),
      });
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      this.logger.error(`GitHub API request failed (${url}): ${reason}`);
      throw new AppException(
        ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
        'Unable to reach GitHub API',
      );
    }

    if (response.status >= 500) {
      throw new AppException(
        ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
        'GitHub API temporarily unavailable',
      );
    }
    if (!response.ok) {
      throw new AppException(
        ERROR_CODES.ERR_OIDC_STATE_INVALID,
        'GitHub identity verification rejected',
      );
    }

    return (await response.json()) as T;
  }

  private resolveEmail(
    profile: GitHubUserProfile,
    emails: readonly GitHubEmailEntry[],
  ): { readonly email: string; readonly verified: boolean } | null {
    const validEmails = emails.filter(
      (entry): entry is GitHubEmailEntry & { readonly email: string } =>
        typeof entry.email === 'string' && entry.email.trim().length > 0,
    );

    // Prefer primary+verified, then any verified address; unverified fallback stays blocked by OidcService.
    const primaryVerified = validEmails.find(
      (entry) => entry.primary === true && entry.verified === true,
    );
    if (primaryVerified) {
      return { email: primaryVerified.email.trim().toLowerCase(), verified: true };
    }

    const anyVerified = validEmails.find((entry) => entry.verified === true);
    if (anyVerified) {
      return { email: anyVerified.email.trim().toLowerCase(), verified: true };
    }

    const primaryUnverified = validEmails.find((entry) => entry.primary === true);
    if (primaryUnverified) {
      return { email: primaryUnverified.email.trim().toLowerCase(), verified: false };
    }

    if (typeof profile.email === 'string' && profile.email.trim().length > 0) {
      return { email: profile.email.trim().toLowerCase(), verified: false };
    }

    if (validEmails[0]) {
      return { email: validEmails[0].email.trim().toLowerCase(), verified: false };
    }

    return null;
  }
}