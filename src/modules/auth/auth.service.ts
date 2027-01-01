import { Injectable, Logger, Optional } from '@nestjs/common';
import { randomUUID } from 'crypto';
import { AUDIT_ACTIONS } from '../../common/constants/audit.constants';
import {
  AUTH_TTL_SECONDS,
  SESSION_REVOKE_REASON,
  TOKEN_BYTES,
  USER_STATUS,
  VERIFICATION_TOKEN_TYPE,
} from '../../common/constants/auth.constants';
import { ERROR_CODES } from '../../common/constants/error.constants';
import { ROLE_NAMES } from '../../common/constants/rbac.constants';
import { REDIS_KEYS, REDIS_TTL_SECONDS } from '../../common/constants/redis.constants';
import { AppException } from '../../common/errors/app.exception';
import type { AuthenticatedUser } from '../../common/types/auth.types';
import { AppConfigService } from '../../config/config.service';
import { MailerPort } from '../../infrastructure/mailer/mailer.port';
import { translatePrismaError } from '../../infrastructure/prisma/prisma-error.util';
import { PrismaService } from '../../infrastructure/prisma/prisma.service';
import { RedisService } from '../../infrastructure/redis/redis.service';
import { AuditService } from '../audit/audit.service';
import { SessionsRepository } from '../sessions/sessions.repository';
import { AuthRepository } from './auth.repository';
import type {
  AuthRequestContext,
  AuthUserSummary,
  CreateSessionResult,
  CsrfTokenResult,
  ForgotPasswordResult,
  IssuedAuthTokens,
  RefreshRotationOutcome,
  RegisterResult,
  ResetPasswordResult,
  UserAuthRecord,
  VerifyEmailResult,
} from './auth.types';
import type { ForgotPasswordDto } from './dto/forgot-password.dto';
import type { LoginDto } from './dto/login.dto';
import type { RegisterDto } from './dto/register.dto';
import type { ResetPasswordDto } from './dto/reset-password.dto';
import type { VerifyEmailDto } from './dto/verify-email.dto';
import { buildPasswordResetEmail, buildVerificationEmail } from './services/auth-mail.helper';
import { JwtKeyService } from './services/jwt-key.service';
import { PasswordService } from './services/password.service';
import { TokenService } from './services/token.service';

const FORGOT_PASSWORD_MESSAGE =
  'If an account exists for that email, a password reset link has been sent';
const RESEND_VERIFICATION_MESSAGE = 'If the account is eligible, a verification email has been sent';

function toUserSummary(user: UserAuthRecord): AuthUserSummary {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    roles: user.roles,
    emailVerified: user.emailVerifiedAt !== null,
  };
}

@Injectable()
export class AuthService {
  private readonly logger = new Logger(AuthService.name);
  private dummyPasswordHashPromise: Promise<string> | null = null;

  constructor(
    private readonly config: AppConfigService,
    private readonly prisma: PrismaService,
    private readonly redis: RedisService,
    private readonly mailer: MailerPort,
    private readonly authRepository: AuthRepository,
    private readonly sessionsRepository: SessionsRepository,
    private readonly passwordService: PasswordService,
    private readonly jwtKeyService: JwtKeyService,
    private readonly tokenService: TokenService,
    @Optional() private readonly auditService?: AuditService,
  ) {}

  getCsrfToken(): CsrfTokenResult {
    return { csrfToken: this.tokenService.generateCsrfToken() };
  }

  async register(dto: RegisterDto): Promise<RegisterResult> {
    const email = dto.email.trim().toLowerCase();
    const passwordHash = await this.passwordService.hash(dto.password);
    const rawVerifyToken = this.tokenService.generateOpaqueToken(TOKEN_BYTES.VERIFICATION);
    const tokenHash = this.tokenService.hashOpaqueToken(rawVerifyToken);
    const expiresAt = new Date(Date.now() + AUTH_TTL_SECONDS.EMAIL_VERIFY * 1000);

    let createdUser: UserAuthRecord;
    try {
      createdUser = await this.prisma.runInTransaction(async (tx) => {
        const defaultRoleId = await this.authRepository.findRoleIdByName(ROLE_NAMES.USER, tx);
        if (!defaultRoleId) {
          throw new AppException(ERROR_CODES.ERR_INTERNAL, 'Default user role is not configured');
        }
        const user = await this.authRepository.createUserWithRole(
          { email, passwordHash, displayName: dto.displayName, roleId: defaultRoleId },
          tx,
        );
        await this.authRepository.createVerificationToken(
          {
            userId: user.id,
            type: VERIFICATION_TOKEN_TYPE.EMAIL_VERIFY,
            tokenHash,
            expiresAt,
          },
          tx,
        );
        return user;
      });
    } catch (error) {
      const mapped = translatePrismaError(error);
      if (mapped?.code === ERROR_CODES.ERR_CONFLICT) {
        throw new AppException(ERROR_CODES.ERR_CONFLICT, 'Unable to register account');
      }
      throw error;
    }

    // Mail and audit I/O run strictly outside the database transaction.
    await this.mailer.send(
      buildVerificationEmail(createdUser.email, createdUser.displayName, this.config.appBaseUrl, rawVerifyToken),
    );
    await this.auditService?.record({
      actorId: createdUser.id,
      targetId: createdUser.id,
      action: AUDIT_ACTIONS.USER_REGISTERED,
    });

    return { message: 'Verification email sent', userId: createdUser.id };
  }

  async resendVerification(dto: ForgotPasswordDto): Promise<ForgotPasswordResult> {
    try {
      const user = await this.authRepository.findUserByEmail(dto.email.trim().toLowerCase());
      if (user && user.status === USER_STATUS.ACTIVE && user.emailVerifiedAt === null) {
        const rawToken = this.tokenService.generateOpaqueToken(TOKEN_BYTES.VERIFICATION);
        await this.authRepository.createVerificationToken({
          userId: user.id,
          type: VERIFICATION_TOKEN_TYPE.EMAIL_VERIFY,
          tokenHash: this.tokenService.hashOpaqueToken(rawToken),
          expiresAt: new Date(Date.now() + AUTH_TTL_SECONDS.EMAIL_VERIFY * 1000),
        });
        await this.mailer.send(
          buildVerificationEmail(user.email, user.displayName, this.config.appBaseUrl, rawToken),
        );
      }
    } catch {
      this.logger.error('Verification email request could not be completed');
    }
    return { message: RESEND_VERIFICATION_MESSAGE };
  }

  async verifyEmail(dto: VerifyEmailDto): Promise<VerifyEmailResult> {
    const tokenHash = this.tokenService.hashOpaqueToken(dto.token);
    const now = new Date();

    const userId = await this.prisma.runInTransaction(async (tx) => {
      const tokenRow = await this.authRepository.findVerificationTokenByHash(
        tokenHash,
        VERIFICATION_TOKEN_TYPE.EMAIL_VERIFY,
        tx,
      );
      if (!tokenRow || tokenRow.usedAt !== null || tokenRow.expiresAt.getTime() <= now.getTime()) {
        throw new AppException(ERROR_CODES.ERR_INVALID_TOKEN);
      }
      const consumed = await this.authRepository.consumeVerificationToken(tokenRow.id, now, tx);
      if (!consumed) {
        throw new AppException(ERROR_CODES.ERR_INVALID_TOKEN);
      }
      await this.authRepository.markEmailVerified(tokenRow.userId, now, tx);
      return tokenRow.userId;
    });

    await this.auditService?.record({
      actorId: userId,
      targetId: userId,
      action: AUDIT_ACTIONS.EMAIL_VERIFIED,
    });

    return { verified: true };
  }

  async forgotPassword(dto: ForgotPasswordDto): Promise<ForgotPasswordResult> {
    const email = dto.email.trim().toLowerCase();
    const user = await this.authRepository.findUserByEmail(email);
    if (!user || user.status !== USER_STATUS.ACTIVE) {
      return { message: FORGOT_PASSWORD_MESSAGE };
    }

    const rawResetToken = this.tokenService.generateOpaqueToken(TOKEN_BYTES.VERIFICATION);
    const tokenHash = this.tokenService.hashOpaqueToken(rawResetToken);
    const now = new Date();
    const expiresAt = new Date(now.getTime() + AUTH_TTL_SECONDS.PASSWORD_RESET * 1000);

    await this.prisma.runInTransaction(async (tx) => {
      await this.authRepository.invalidateUserVerificationTokens(
        user.id,
        VERIFICATION_TOKEN_TYPE.PASSWORD_RESET,
        now,
        tx,
      );
      await this.authRepository.createVerificationToken(
        {
          userId: user.id,
          type: VERIFICATION_TOKEN_TYPE.PASSWORD_RESET,
          tokenHash,
          expiresAt,
        },
        tx,
      );
    });

    await this.mailer.send(
      buildPasswordResetEmail(user.email, user.displayName, this.config.appBaseUrl, rawResetToken),
    );
    await this.auditService?.record({
      actorId: user.id,
      targetId: user.id,
      action: AUDIT_ACTIONS.PASSWORD_RESET_REQUESTED,
    });

    return { message: FORGOT_PASSWORD_MESSAGE };
  }

  async resetPassword(dto: ResetPasswordDto): Promise<ResetPasswordResult> {
    const tokenHash = this.tokenService.hashOpaqueToken(dto.token);
    // Compute Argon2id outside the transaction to avoid holding DB locks during CPU/memory work.
    const newPasswordHash = await this.passwordService.hash(dto.newPassword);
    const now = new Date();

    const { userId, tokenVersion } = await this.prisma.runInTransaction(async (tx) => {
      const tokenRow = await this.authRepository.findVerificationTokenByHash(
        tokenHash,
        VERIFICATION_TOKEN_TYPE.PASSWORD_RESET,
        tx,
      );
      if (!tokenRow || tokenRow.usedAt !== null || tokenRow.expiresAt.getTime() <= now.getTime()) {
        throw new AppException(ERROR_CODES.ERR_INVALID_TOKEN);
      }

      const consumed = await this.authRepository.consumeVerificationToken(tokenRow.id, now, tx);
      if (!consumed) {
        throw new AppException(ERROR_CODES.ERR_INVALID_TOKEN);
      }
      await this.authRepository.invalidateUserVerificationTokens(
        tokenRow.userId,
        VERIFICATION_TOKEN_TYPE.PASSWORD_RESET,
        now,
        tx,
      );
      const nextTokenVersion = await this.authRepository.updatePasswordAndBumpTokenVersion(
        tokenRow.userId,
        newPasswordHash,
        tx,
      );
      await this.sessionsRepository.revokeAllUserSessions(
        tokenRow.userId,
        SESSION_REVOKE_REASON.PASSWORD_RESET,
        now,
        tx,
      );
      return { userId: tokenRow.userId, tokenVersion: nextTokenVersion };
    });

    // Denylist pre-reset access JWTs by tokenVersion (avoids same-second lockout race) outside tx.
    await this.redis.setEx(
      REDIS_KEYS.revokedUser(userId),
      REDIS_TTL_SECONDS.REVOKED_USER,
      `tv:${tokenVersion}`,
    );
    await this.auditService?.record({
      actorId: userId,
      targetId: userId,
      action: AUDIT_ACTIONS.PASSWORD_RESET_COMPLETED,
    });

    return { reset: true };
  }

  async login(dto: LoginDto, context: AuthRequestContext): Promise<CreateSessionResult> {
    const email = dto.email.trim().toLowerCase();
    const user = await this.authRepository.findUserByEmail(email);

    // Always execute Argon2id verification to keep unknown-email and wrong-password responses uniform.
    const hashToVerify = user?.passwordHash ?? (await this.getDummyPasswordHash());
    const passwordMatches = await this.passwordService.verify(hashToVerify, dto.password);

    if (!user || !user.passwordHash || !passwordMatches) {
      await this.auditService?.record({
        actorId: user?.id ?? null,
        targetId: user?.id ?? null,
        action: AUDIT_ACTIONS.LOGIN_FAILED,
        ipAddress: context.ipAddress,
        userAgent: context.userAgent,
        metadata: { reason: 'invalid_credentials' },
      });
      throw new AppException(ERROR_CODES.ERR_INVALID_CREDENTIALS);
    }
    if (user.status !== USER_STATUS.ACTIVE) {
      await this.auditService?.record({
        actorId: user.id,
        targetId: user.id,
        action: AUDIT_ACTIONS.LOGIN_FAILED,
        ipAddress: context.ipAddress,
        userAgent: context.userAgent,
        metadata: { reason: 'account_suspended' },
      });
      throw new AppException(ERROR_CODES.ERR_ACCOUNT_SUSPENDED);
    }

    const session = await this.createSessionForUser(user.id, context.ipAddress, context.userAgent);
    await this.auditService?.record({
      actorId: session.user.id,
      targetId: session.user.id,
      action: AUDIT_ACTIONS.LOGIN_SUCCESS,
      ipAddress: context.ipAddress,
      userAgent: context.userAgent,
      metadata: { sessionId: session.sessionId },
    });
    return session;
  }

  async createSessionForUser(
    userId: string,
    ipAddress: string | null,
    userAgent: string | null,
  ): Promise<CreateSessionResult> {
    const now = new Date();
    const expiresAt = new Date(now.getTime() + AUTH_TTL_SECONDS.REFRESH_TOKEN * 1000);
    const refreshToken = this.tokenService.generateOpaqueToken(TOKEN_BYTES.REFRESH);
    const refreshTokenHash = this.tokenService.hashOpaqueToken(refreshToken);
    const csrfToken = this.tokenService.generateCsrfToken();

    const { user, sessionId } = await this.prisma.runInTransaction(async (tx) => {
      const loadedUser = await this.authRepository.findUserByIdWithRoles(userId, tx);
      if (!loadedUser) {
        throw new AppException(ERROR_CODES.ERR_NOT_FOUND, `User(${userId}) not found`);
      }
      if (loadedUser.status !== USER_STATUS.ACTIVE) {
        throw new AppException(ERROR_CODES.ERR_ACCOUNT_SUSPENDED);
      }
      const session = await this.sessionsRepository.createSession(
        { userId: loadedUser.id, ipAddress, userAgent, expiresAt },
        tx,
      );
      await this.authRepository.createRefreshToken(
        { sessionId: session.id, userId: loadedUser.id, tokenHash: refreshTokenHash, expiresAt },
        tx,
      );
      await this.authRepository.updateLastLogin(loadedUser.id, now, tx);
      return { user: loadedUser, sessionId: session.id };
    });

    const accessToken = await this.jwtKeyService.signAccessToken({
      sub: user.id,
      sid: sessionId,
      jti: randomUUID(),
      roles: user.roles,
      tv: user.tokenVersion,
    });

    return {
      sessionId,
      user: toUserSummary(user),
      accessToken,
      refreshToken,
      csrfToken,
    };
  }

  async rotateRefreshToken(rawRefreshToken: string | undefined): Promise<IssuedAuthTokens> {
    if (!rawRefreshToken || rawRefreshToken.trim().length === 0) {
      throw new AppException(ERROR_CODES.ERR_INVALID_REFRESH_TOKEN);
    }

    // Step 1: Hash incoming opaque refresh token before entering the transaction.
    const tokenHash = this.tokenService.hashOpaqueToken(rawRefreshToken);
    const now = new Date();
    const outcome = await this.executeRefreshRotationTx(tokenHash, now);

    // Step 5: Side effects and Redis denylist writes run strictly after COMMIT.
    if (outcome.kind === 'reuse') {
      await this.redis.setEx(
        REDIS_KEYS.revokedSession(outcome.sessionId),
        REDIS_TTL_SECONDS.REVOKED_SESSION,
        '1',
      );
      await this.auditService?.record({
        actorId: outcome.userId,
        targetId: outcome.userId,
        action: AUDIT_ACTIONS.TOKEN_REUSE_DETECTED,
        metadata: { sessionId: outcome.sessionId },
      });
      throw new AppException(ERROR_CODES.ERR_TOKEN_REUSE_DETECTED);
    }
    if (outcome.kind === 'suspended') {
      throw new AppException(ERROR_CODES.ERR_ACCOUNT_SUSPENDED);
    }
    if (outcome.kind === 'invalid') {
      throw new AppException(ERROR_CODES.ERR_INVALID_REFRESH_TOKEN);
    }

    const accessToken = await this.jwtKeyService.signAccessToken({
      sub: outcome.user.id,
      sid: outcome.sessionId,
      jti: randomUUID(),
      roles: outcome.user.roles,
      tv: outcome.user.tokenVersion,
    });

    return {
      accessToken,
      refreshToken: outcome.refreshToken,
      csrfToken: outcome.csrfToken,
    };
  }

  async logout(user: AuthenticatedUser): Promise<void> {
    const now = new Date();
    await this.prisma.runInTransaction(async (tx) => {
      await this.sessionsRepository.revokeSessionChain(
        user.sessionId,
        SESSION_REVOKE_REASON.LOGOUT,
        now,
        tx,
      );
    });
    await this.redis.setEx(
      REDIS_KEYS.revokedSession(user.sessionId),
      REDIS_TTL_SECONDS.REVOKED_SESSION,
      '1',
    );
    await this.auditService?.record({
      actorId: user.id,
      targetId: user.id,
      action: AUDIT_ACTIONS.LOGOUT,
      metadata: { sessionId: user.sessionId },
    });
  }

  async logoutAll(user: AuthenticatedUser): Promise<void> {
    const now = new Date();
    const tokenVersion = await this.prisma.runInTransaction(async (tx) => {
      await this.sessionsRepository.revokeAllUserSessions(
        user.id,
        SESSION_REVOKE_REASON.LOGOUT_ALL,
        now,
        tx,
      );
      return this.authRepository.bumpTokenVersion(user.id, tx);
    });
    await Promise.all([
      this.redis.setEx(
        REDIS_KEYS.revokedUser(user.id),
        REDIS_TTL_SECONDS.REVOKED_USER,
        `tv:${tokenVersion}`,
      ),
      this.redis.setEx(
        REDIS_KEYS.revokedSession(user.sessionId),
        REDIS_TTL_SECONDS.REVOKED_SESSION,
        '1',
      ),
    ]);
    await this.auditService?.record({
      actorId: user.id,
      targetId: user.id,
      action: AUDIT_ACTIONS.LOGOUT_ALL,
    });
  }

  private async executeRefreshRotationTx(
    tokenHash: string,
    now: Date,
  ): Promise<RefreshRotationOutcome> {
    return this.prisma.runInTransaction(async (tx) => {
      // Step 2: Lock the single refresh_tokens row to serialize concurrent refreshes.
      const locked = await this.authRepository.lockRefreshTokenByHash(tokenHash, tx);
      if (!locked) {
        return { kind: 'invalid' };
      }

      if (locked.used_at !== null || locked.revoked_at !== null) {
        // Replay detected: revoke the entire session_id token chain inside this tx and commit.
        await this.sessionsRepository.revokeSessionChain(
          locked.session_id,
          SESSION_REVOKE_REASON.REUSE_DETECTED,
          now,
          tx,
        );
        return { kind: 'reuse', sessionId: locked.session_id, userId: locked.user_id };
      }

      if (locked.expires_at.getTime() <= now.getTime()) {
        return { kind: 'invalid' };
      }

      const user = await this.authRepository.findUserByIdWithRoles(locked.user_id, tx);
      if (!user) {
        return { kind: 'invalid' };
      }
      if (user.status !== USER_STATUS.ACTIVE) {
        return { kind: 'suspended' };
      }

      // Step 3-4: Prepare and persist the replacement token inside the same session_id chain.
      const nextRefreshToken = this.tokenService.generateOpaqueToken(TOKEN_BYTES.REFRESH);
      const nextRefreshTokenHash = this.tokenService.hashOpaqueToken(nextRefreshToken);
      const nextExpiresAt = new Date(now.getTime() + AUTH_TTL_SECONDS.REFRESH_TOKEN * 1000);

      const createdToken = await this.authRepository.createRefreshToken(
        {
          sessionId: locked.session_id,
          userId: locked.user_id,
          tokenHash: nextRefreshTokenHash,
          expiresAt: nextExpiresAt,
        },
        tx,
      );
      await this.authRepository.markRefreshTokenRotated(locked.id, createdToken.id, now, tx);
      await this.sessionsRepository.touchSession(locked.session_id, now, nextExpiresAt, tx);

      return {
        kind: 'rotated',
        sessionId: locked.session_id,
        user,
        refreshToken: nextRefreshToken,
        csrfToken: this.tokenService.generateCsrfToken(),
      };
    });
  }

  private getDummyPasswordHash(): Promise<string> {
    if (!this.dummyPasswordHashPromise) {
      this.dummyPasswordHashPromise = this.passwordService
        .hash(this.tokenService.generateOpaqueToken(TOKEN_BYTES.REFRESH))
        .catch((err: unknown) => {
          this.dummyPasswordHashPromise = null;
          throw err;
        });
    }
    return this.dummyPasswordHashPromise;
  }
}
