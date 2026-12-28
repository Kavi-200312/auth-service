import type { OAuthProvider } from '../../common/constants/auth.constants';

export interface OidcTransactionRecord {
  readonly nonce: string;
  readonly codeVerifier: string;
  readonly txnHash: string;
  readonly createdAt: number;
}

export interface OidcPkceParams {
  readonly state: string;
  readonly nonce: string;
  readonly codeVerifier: string;
  readonly codeChallenge: string;
}

export interface OidcAuthorizationRequest {
  readonly state: string;
  readonly nonce: string;
  readonly codeChallenge: string;
  readonly redirectUri: string;
}

export interface OidcCodeExchangeInput {
  readonly code: string;
  readonly state: string;
  readonly nonce: string;
  readonly codeVerifier: string;
  readonly redirectUri: string;
}

export interface OidcStartResult {
  readonly authorizationUrl: string;
  readonly state: string;
  readonly txnToken: string;
}

export interface OidcIdentity {
  readonly provider: 'google';
  readonly providerUserId: string;
  readonly email: string;
  readonly emailVerified: boolean;
  readonly displayName: string;
}

export interface OidcLinkOutcome {
  readonly userId: string;
  readonly created: boolean;
  readonly linked: boolean;
}

export interface OidcLinkedAccountView {
  readonly provider: OAuthProvider;
  readonly providerEmail: string | null;
  readonly emailVerified: boolean;
  readonly linkedAt: Date;
}

export interface OidcIssuedSession {
  readonly accessToken: string;
  readonly refreshToken: string;
  readonly csrfToken: string;
  readonly sessionId: string;
}

export interface OidcSessionIssuer {
  issueSessionCookies(
    userId: string,
    ipAddress: string | null,
    userAgent: string | null,
  ): Promise<OidcIssuedSession>;
}

export interface OidcCallbackInput {
  readonly code: unknown;
  readonly state: unknown;
  readonly txnCookie: string | undefined;
  readonly ipAddress: string | null;
  readonly userAgent: string | null;
}

export interface OidcCallbackResult {
  readonly redirectUrl: string;
  readonly session: OidcIssuedSession;
  readonly userId: string;
  readonly created: boolean;
  readonly linked: boolean;
}

export interface OidcOauthAccountWithUser {
  readonly id: string;
  readonly user: {
    readonly id: string;
    readonly status: string;
    readonly email: string;
  };
}

export interface OidcUserSummary {
  readonly id: string;
  readonly status: string;
  readonly emailVerifiedAt: Date | null;
}

export interface LockedOidcUserRow {
  readonly id: string;
  readonly password_hash: string | null;
}
