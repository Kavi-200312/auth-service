import type { JWK, KeyLike } from 'jose';
import type { UserStatus, VerificationTokenType } from '../../common/constants/auth.constants';

export interface AccessTokenInput {
  readonly sub: string;
  readonly sid: string;
  readonly jti: string;
  readonly roles: readonly string[];
  readonly tv: number;
}

export interface IssuedAuthTokens {
  readonly accessToken: string;
  readonly refreshToken: string;
  readonly csrfToken: string;
}

export interface AuthUserSummary {
  readonly id: string;
  readonly email: string;
  readonly displayName: string;
  readonly roles: readonly string[];
  readonly emailVerified: boolean;
}

export interface UserAuthRecord {
  readonly id: string;
  readonly email: string;
  readonly passwordHash: string | null;
  readonly displayName: string;
  readonly status: UserStatus;
  readonly emailVerifiedAt: Date | null;
  readonly tokenVersion: number;
  readonly roles: readonly string[];
}

export interface CreateSessionResult extends IssuedAuthTokens {
  readonly sessionId: string;
  readonly user: AuthUserSummary;
}

export interface LoginResponseBody {
  readonly user: AuthUserSummary;
  readonly csrfToken: string;
}

export interface RegisterResult {
  readonly message: string;
  readonly userId: string;
}

export interface VerifyEmailResult {
  readonly verified: true;
}

export interface ForgotPasswordResult {
  readonly message: string;
}

export interface ResetPasswordResult {
  readonly reset: true;
}

export interface CsrfTokenResult {
  readonly csrfToken: string;
}

export interface AuthRequestContext {
  readonly ipAddress: string | null;
  readonly userAgent: string | null;
}

export interface LockedRefreshTokenRow {
  readonly id: string;
  readonly session_id: string;
  readonly user_id: string;
  readonly token_hash: string;
  readonly used_at: Date | null;
  readonly revoked_at: Date | null;
  readonly expires_at: Date;
}

export type RefreshRotationOutcome =
  | { readonly kind: 'invalid' }
  | { readonly kind: 'suspended' }
  | { readonly kind: 'reuse'; readonly sessionId: string; readonly userId: string }
  | {
      readonly kind: 'rotated';
      readonly sessionId: string;
      readonly user: UserAuthRecord;
      readonly refreshToken: string;
      readonly csrfToken: string;
    };

export interface PublicJwk extends JWK {
  readonly kid: string;
  readonly use: 'sig';
  readonly alg: 'RS256';
}

export interface JwksDocument {
  readonly keys: readonly PublicJwk[];
}

export interface VerificationTokenRow {
  readonly id: string;
  readonly userId: string;
  readonly expiresAt: Date;
  readonly usedAt: Date | null;
}

export interface CreateUserWithRoleInput {
  readonly email: string;
  readonly passwordHash: string;
  readonly displayName: string;
  readonly roleId: string;
}

export interface CreateVerificationTokenInput {
  readonly userId: string;
  readonly type: VerificationTokenType;
  readonly tokenHash: string;
  readonly expiresAt: Date;
}

export interface CreateRefreshTokenInput {
  readonly sessionId: string;
  readonly userId: string;
  readonly tokenHash: string;
  readonly expiresAt: Date;
}

export interface LoadedKeyState {
  readonly activeKeyId: string;
  readonly signingKey: KeyLike;
  readonly verifyKeys: ReadonlyMap<string, KeyLike>;
  readonly jwks: JwksDocument;
}
