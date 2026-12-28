import { Injectable } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import {
  USER_STATUS,
  type OAuthProvider,
} from '../../common/constants/auth.constants';
import { ERROR_CODES } from '../../common/constants/error.constants';
import { ROLE_NAMES } from '../../common/constants/rbac.constants';
import { AppException } from '../../common/errors/app.exception';
import { translatePrismaError } from '../../infrastructure/prisma/prisma-error.util';
import { PrismaService } from '../../infrastructure/prisma/prisma.service';
import type {
  LockedOidcUserRow,
  OidcIdentity,
  OidcLinkedAccountView,
  OidcOauthAccountWithUser,
  OidcUserSummary,
} from './oidc.types';

@Injectable()
export class OidcRepository {
  constructor(private readonly prisma: PrismaService) {}

  async findOauthAccountWithUser(
    tx: Prisma.TransactionClient,
    provider: OAuthProvider,
    providerUserId: string,
  ): Promise<OidcOauthAccountWithUser | null> {
    return tx.oauthAccount.findUnique({
      where: {
        provider_providerUserId: { provider, providerUserId },
      },
      select: {
        id: true,
        user: {
          select: {
            id: true,
            status: true,
            email: true,
          },
        },
      },
    });
  }

  async findUserByEmail(
    tx: Prisma.TransactionClient,
    normalizedEmail: string,
  ): Promise<OidcUserSummary | null> {
    return tx.user.findUnique({
      where: { email: normalizedEmail },
      select: {
        id: true,
        status: true,
        emailVerifiedAt: true,
      },
    });
  }

  async createOidcUserWithAccount(
    tx: Prisma.TransactionClient,
    identity: OidcIdentity,
  ): Promise<string> {
    const defaultRole = await tx.role.findUnique({
      where: { name: ROLE_NAMES.USER },
      select: { id: true },
    });
    if (!defaultRole) {
      throw new AppException(ERROR_CODES.ERR_INTERNAL, 'Default user role is missing');
    }

    try {
      const user = await tx.user.create({
        data: {
          email: identity.email,
          passwordHash: null,
          displayName: identity.displayName,
          status: USER_STATUS.ACTIVE,
          emailVerifiedAt: new Date(),
        },
        select: { id: true },
      });

      await tx.oauthAccount.create({
        data: {
          userId: user.id,
          provider: identity.provider,
          providerUserId: identity.providerUserId,
          providerEmail: identity.email,
          emailVerified: true,
        },
      });

      await tx.userRole.create({
        data: {
          userId: user.id,
          roleId: defaultRole.id,
        },
      });

      return user.id;
    } catch (error) {
      const translated = translatePrismaError(error);
      if (translated) {
        throw translated;
      }
      throw error;
    }
  }

  async linkOauthAccount(
    tx: Prisma.TransactionClient,
    userId: string,
    identity: OidcIdentity,
  ): Promise<void> {
    try {
      await tx.oauthAccount.create({
        data: {
          userId,
          provider: identity.provider,
          providerUserId: identity.providerUserId,
          providerEmail: identity.email,
          emailVerified: true,
        },
      });
    } catch (error) {
      const translated = translatePrismaError(error);
      if (translated) {
        throw translated;
      }
      throw error;
    }
  }

  async listAccounts(userId: string): Promise<readonly OidcLinkedAccountView[]> {
    const rows = await this.prisma.oauthAccount.findMany({
      where: { userId },
      orderBy: { linkedAt: 'asc' },
      select: {
        provider: true,
        providerEmail: true,
        emailVerified: true,
        linkedAt: true,
      },
    });
    return rows.map((row) => ({
      provider: row.provider as OAuthProvider,
      providerEmail: row.providerEmail,
      emailVerified: row.emailVerified,
      linkedAt: row.linkedAt,
    }));
  }

  async unlinkAccount(
    tx: Prisma.TransactionClient,
    userId: string,
    provider: OAuthProvider,
  ): Promise<void> {
    // Lock the user row to serialize concurrent dual-provider unlink attempts on passwordless accounts.
    const lockedUsers = await tx.$queryRaw<readonly LockedOidcUserRow[]>`
      SELECT id, password_hash FROM users WHERE id = ${userId}::uuid FOR UPDATE
    `;
    const user = lockedUsers[0];
    if (!user) {
      throw new AppException(ERROR_CODES.ERR_NOT_FOUND, 'User not found');
    }

    const accounts = await tx.oauthAccount.findMany({
      where: { userId },
      select: { id: true, provider: true },
    });
    const target = accounts.find((account) => account.provider === provider);
    if (!target) {
      throw new AppException(ERROR_CODES.ERR_NOT_FOUND, 'Linked account not found');
    }

    if (user.password_hash === null && accounts.length <= 1) {
      throw new AppException(ERROR_CODES.ERR_LAST_AUTH_METHOD);
    }

    await tx.oauthAccount.delete({
      where: {
        userId_provider: { userId, provider },
      },
    });
  }
}
