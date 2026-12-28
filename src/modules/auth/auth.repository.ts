import { Injectable } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import type {
  UserStatus,
  VerificationTokenType,
} from '../../common/constants/auth.constants';
import { PrismaService } from '../../infrastructure/prisma/prisma.service';
import type {
  LockedRefreshTokenRow,
  UserAuthRecord,
  VerificationTokenRow,
} from './auth.types';

const USER_AUTH_SELECT = {
  id: true,
  email: true,
  passwordHash: true,
  displayName: true,
  status: true,
  emailVerifiedAt: true,
  tokenVersion: true,
  userRoles: {
    select: {
      role: {
        select: {
          name: true,
        },
      },
    },
  },
} as const;

type PrismaUserAuthRow = Prisma.UserGetPayload<{ select: typeof USER_AUTH_SELECT }>;

function mapUserAuthRow(row: PrismaUserAuthRow): UserAuthRecord {
  return {
    id: row.id,
    email: row.email,
    passwordHash: row.passwordHash,
    displayName: row.displayName,
    status: row.status as UserStatus,
    emailVerifiedAt: row.emailVerifiedAt,
    tokenVersion: row.tokenVersion,
    roles: row.userRoles.map((entry) => entry.role.name),
  };
}

@Injectable()
export class AuthRepository {
  constructor(private readonly prisma: PrismaService) {}

  private client(tx?: Prisma.TransactionClient): PrismaService | Prisma.TransactionClient {
    return tx ?? this.prisma;
  }

  async findUserByEmail(
    email: string,
    tx?: Prisma.TransactionClient,
  ): Promise<UserAuthRecord | null> {
    const row = await this.client(tx).user.findUnique({
      where: { email },
      select: USER_AUTH_SELECT,
    });
    return row ? mapUserAuthRow(row) : null;
  }

  async findUserByIdWithRoles(
    userId: string,
    tx?: Prisma.TransactionClient,
  ): Promise<UserAuthRecord | null> {
    const row = await this.client(tx).user.findUnique({
      where: { id: userId },
      select: USER_AUTH_SELECT,
    });
    return row ? mapUserAuthRow(row) : null;
  }

  async findRoleIdByName(
    name: string,
    tx?: Prisma.TransactionClient,
  ): Promise<string | null> {
    const row = await this.client(tx).role.findUnique({
      where: { name },
      select: { id: true },
    });
    return row?.id ?? null;
  }

  async createUserWithRole(
    input: {
      readonly email: string;
      readonly passwordHash: string;
      readonly displayName: string;
      readonly roleId: string;
    },
    tx?: Prisma.TransactionClient,
  ): Promise<UserAuthRecord> {
    const row = await this.client(tx).user.create({
      data: {
        email: input.email,
        passwordHash: input.passwordHash,
        displayName: input.displayName,
        userRoles: {
          create: {
            roleId: input.roleId,
          },
        },
      },
      select: USER_AUTH_SELECT,
    });
    return mapUserAuthRow(row);
  }

  async updateLastLogin(
    userId: string,
    now: Date,
    tx?: Prisma.TransactionClient,
  ): Promise<void> {
    await this.client(tx).user.update({
      where: { id: userId },
      data: { lastLoginAt: now },
    });
  }

  async markEmailVerified(
    userId: string,
    now: Date,
    tx?: Prisma.TransactionClient,
  ): Promise<void> {
    await this.client(tx).user.update({
      where: { id: userId },
      data: { emailVerifiedAt: now },
    });
  }

  async updatePasswordAndBumpTokenVersion(
    userId: string,
    passwordHash: string,
    tx?: Prisma.TransactionClient,
  ): Promise<void> {
    await this.client(tx).user.update({
      where: { id: userId },
      data: {
        passwordHash,
        tokenVersion: { increment: 1 },
      },
    });
  }

  async bumpTokenVersion(
    userId: string,
    tx?: Prisma.TransactionClient,
  ): Promise<void> {
    await this.client(tx).user.update({
      where: { id: userId },
      data: {
        tokenVersion: { increment: 1 },
      },
    });
  }

  async createVerificationToken(
    input: {
      readonly userId: string;
      readonly type: VerificationTokenType;
      readonly tokenHash: string;
      readonly expiresAt: Date;
    },
    tx?: Prisma.TransactionClient,
  ): Promise<void> {
    await this.client(tx).verificationToken.create({
      data: {
        userId: input.userId,
        type: input.type,
        tokenHash: input.tokenHash,
        expiresAt: input.expiresAt,
      },
    });
  }

  async findVerificationTokenByHash(
    tokenHash: string,
    type: VerificationTokenType,
    tx?: Prisma.TransactionClient,
  ): Promise<VerificationTokenRow | null> {
    return this.client(tx).verificationToken.findFirst({
      where: { tokenHash, type },
      select: {
        id: true,
        userId: true,
        expiresAt: true,
        usedAt: true,
      },
    });
  }

  async consumeVerificationToken(
    id: string,
    now: Date,
    tx?: Prisma.TransactionClient,
  ): Promise<boolean> {
    const result = await this.client(tx).verificationToken.updateMany({
      where: { id, usedAt: null },
      data: { usedAt: now },
    });
    return result.count === 1;
  }

  async invalidateUserVerificationTokens(
    userId: string,
    type: VerificationTokenType,
    now: Date,
    tx?: Prisma.TransactionClient,
  ): Promise<void> {
    await this.client(tx).verificationToken.updateMany({
      where: { userId, type, usedAt: null },
      data: { usedAt: now },
    });
  }

  async createRefreshToken(
    input: {
      readonly sessionId: string;
      readonly userId: string;
      readonly tokenHash: string;
      readonly expiresAt: Date;
    },
    tx?: Prisma.TransactionClient,
  ): Promise<{ readonly id: string }> {
    return this.client(tx).refreshToken.create({
      data: {
        sessionId: input.sessionId,
        userId: input.userId,
        tokenHash: input.tokenHash,
        expiresAt: input.expiresAt,
      },
      select: { id: true },
    });
  }

  async lockRefreshTokenByHash(
    tokenHash: string,
    tx: Prisma.TransactionClient,
  ): Promise<LockedRefreshTokenRow | null> {
    // Lock strictly the single refresh_tokens row to serialize concurrent tab refreshes without deadlocks.
    const rows = await tx.$queryRaw<LockedRefreshTokenRow[]>`
      SELECT id, session_id, user_id, token_hash, used_at, revoked_at, expires_at
      FROM refresh_tokens
      WHERE token_hash = ${tokenHash}
      FOR UPDATE
    `;
    return rows[0] ?? null;
  }

  async markRefreshTokenRotated(
    tokenId: string,
    replacedById: string,
    now: Date,
    tx: Prisma.TransactionClient,
  ): Promise<void> {
    await tx.refreshToken.update({
      where: { id: tokenId },
      data: {
        usedAt: now,
        replacedById,
      },
    });
  }
}
