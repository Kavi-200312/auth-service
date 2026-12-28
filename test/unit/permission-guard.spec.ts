import type { ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { ERROR_CODES } from '@/common/constants/error.constants';
import { PERMISSION_CODES, PERMISSION_EFFECT, ROLE_NAMES, SCOPE_CODES } from '@/common/constants/rbac.constants';
import { REDIS_KEYS, REDIS_TTL_SECONDS } from '@/common/constants/redis.constants';
import { AppException } from '@/common/errors/app.exception';
import { PermissionGuard } from '@/common/guards/permission.guard';
import type { RequestWithUser } from '@/common/types/auth.types';
import type { PrismaService } from '@/infrastructure/prisma/prisma.service';
import type { RedisService } from '@/infrastructure/redis/redis.service';
import type { RbacRepository } from '@/modules/rbac/rbac.repository';
import { RbacService } from '@/modules/rbac/rbac.service';
import type { ScopeEvaluatorRegistry } from '@/modules/rbac/scope-evaluator.registry';

function createExecutionContext(request: RequestWithUser): ExecutionContext {
  return {
    getHandler: jest.fn(),
    getClass: jest.fn(),
    switchToHttp: () => ({
      getRequest: () => request,
    }),
  } as unknown as ExecutionContext;
}

describe('PermissionGuard', () => {
  const userId = '11111111-1111-4111-8111-111111111111';

  let reflector: jest.Mocked<Pick<Reflector, 'getAllAndOverride'>>;
  let redis: {
    get: jest.Mock<Promise<string | null>, [string]>;
    setEx: jest.Mock<Promise<'OK'>, [string, number, string]>;
    del: jest.Mock<Promise<number>, string[]>;
    getClient: jest.Mock;
  };
  let rbacRepo: jest.Mocked<Pick<RbacRepository, 'findRawRoleGrantsByUserId'>>;
  let rbacService: RbacService;
  let guard: PermissionGuard;

  beforeEach(() => {
    reflector = {
      getAllAndOverride: jest.fn(),
    };
    redis = {
      get: jest.fn(),
      setEx: jest.fn().mockResolvedValue('OK'),
      del: jest.fn().mockResolvedValue(1),
      getClient: jest.fn(),
    };
    rbacRepo = {
      findRawRoleGrantsByUserId: jest.fn(),
    };

    rbacService = new RbacService(
      {} as PrismaService,
      redis as unknown as RedisService,
      rbacRepo as unknown as RbacRepository,
      {} as ScopeEvaluatorRegistry,
    );
    guard = new PermissionGuard(reflector as unknown as Reflector, rbacService);
  });

  const authenticatedRequest = (): RequestWithUser =>
    ({
      user: {
        id: userId,
        sessionId: '22222222-2222-4222-8222-222222222222',
        tokenId: '33333333-3333-4333-8333-333333333333',
        roles: [ROLE_NAMES.MANAGER],
        tokenVersion: 1,
        issuedAt: 1735390000,
      },
    }) as unknown as RequestWithUser;

  it('allows routes with no required permissions without querying Redis or DB', async () => {
    reflector.getAllAndOverride.mockReturnValueOnce(undefined);
    const req = {} as RequestWithUser;

    await expect(guard.canActivate(createExecutionContext(req))).resolves.toBe(true);
    expect(redis.get).not.toHaveBeenCalled();
    expect(rbacRepo.findRawRoleGrantsByUserId).not.toHaveBeenCalled();
  });

  it('rejects 401 when route requires permissions but request.user is absent', async () => {
    reflector.getAllAndOverride.mockReturnValueOnce([PERMISSION_CODES.USERS_READ]);
    const req = {} as RequestWithUser;

    await expect(guard.canActivate(createExecutionContext(req))).rejects.toMatchObject({
      code: ERROR_CODES.ERR_UNAUTHORIZED,
    });
  });

  it('serves effective permissions from Redis cache hit without hitting DB', async () => {
    reflector.getAllAndOverride.mockReturnValueOnce([PERMISSION_CODES.USERS_READ]);
    const cachedMap = {
      [PERMISSION_CODES.USERS_READ]: {
        scope: SCOPE_CODES.TEAM,
        rank: 20,
        matchedRole: ROLE_NAMES.MANAGER,
      },
    };
    redis.get.mockResolvedValueOnce(JSON.stringify(cachedMap));
    const req = authenticatedRequest();

    await expect(guard.canActivate(createExecutionContext(req))).resolves.toBe(true);
    expect(redis.get).toHaveBeenCalledWith(REDIS_KEYS.rbacEffective(userId));
    expect(rbacRepo.findRawRoleGrantsByUserId).not.toHaveBeenCalled();
    expect(req.resolvedScopes).toEqual(cachedMap);
  });

  it('populates Redis cache on miss and attaches resolvedScopes', async () => {
    reflector.getAllAndOverride.mockReturnValueOnce([PERMISSION_CODES.USERS_READ]);
    redis.get.mockResolvedValueOnce(null);
    rbacRepo.findRawRoleGrantsByUserId.mockResolvedValueOnce([
      {
        roleName: ROLE_NAMES.USER,
        permissionCode: PERMISSION_CODES.USERS_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.OWN,
        scopeRank: 10,
      },
      {
        roleName: ROLE_NAMES.MANAGER,
        permissionCode: PERMISSION_CODES.USERS_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.TEAM,
        scopeRank: 20,
      },
    ]);

    const expectedMap = {
      [PERMISSION_CODES.USERS_READ]: {
        scope: SCOPE_CODES.TEAM,
        rank: 20,
        matchedRole: ROLE_NAMES.MANAGER,
      },
    };
    const req = authenticatedRequest();

    await expect(guard.canActivate(createExecutionContext(req))).resolves.toBe(true);
    expect(rbacRepo.findRawRoleGrantsByUserId).toHaveBeenCalledWith(userId);
    expect(redis.setEx).toHaveBeenCalledWith(
      REDIS_KEYS.rbacEffective(userId),
      REDIS_TTL_SECONDS.RBAC_EFFECTIVE,
      JSON.stringify(expectedMap),
    );
    expect(req.resolvedScopes).toEqual(expectedMap);
  });

  it('throws 403 ERR_FORBIDDEN when required permission is missing or explicitly denied', async () => {
    reflector.getAllAndOverride.mockReturnValueOnce([PERMISSION_CODES.AUDIT_READ]);
    redis.get.mockResolvedValueOnce(null);
    rbacRepo.findRawRoleGrantsByUserId.mockResolvedValueOnce([
      {
        roleName: ROLE_NAMES.MANAGER,
        permissionCode: PERMISSION_CODES.AUDIT_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.TEAM,
        scopeRank: 20,
      },
      {
        roleName: 'restricted',
        permissionCode: PERMISSION_CODES.AUDIT_READ,
        effect: PERMISSION_EFFECT.DENY,
        scopeCode: SCOPE_CODES.ALL,
        scopeRank: 100,
      },
    ]);

    const req = authenticatedRequest();

    await expect(guard.canActivate(createExecutionContext(req))).rejects.toMatchObject({
      code: ERROR_CODES.ERR_FORBIDDEN,
    });
    expect(req.resolvedScopes).toBeUndefined();
  });

  it('fails closed with 503 ERR_SERVICE_UNAVAILABLE when Redis throws', async () => {
    reflector.getAllAndOverride.mockReturnValueOnce([PERMISSION_CODES.USERS_READ]);
    redis.get.mockRejectedValueOnce(new Error('ECONNREFUSED'));
    const req = authenticatedRequest();

    await expect(guard.canActivate(createExecutionContext(req))).rejects.toBeInstanceOf(
      AppException,
    );
    await expect(
      (async () => {
        reflector.getAllAndOverride.mockReturnValueOnce([PERMISSION_CODES.USERS_READ]);
        redis.get.mockRejectedValueOnce(new Error('ECONNREFUSED'));
        return guard.canActivate(createExecutionContext(req));
      })(),
    ).rejects.toMatchObject({
      code: ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
    });
  });

  it('recomputes from DB when cached JSON is corrupted', async () => {
    reflector.getAllAndOverride.mockReturnValueOnce([PERMISSION_CODES.USERS_READ]);
    redis.get.mockResolvedValueOnce('{not-valid-json');
    rbacRepo.findRawRoleGrantsByUserId.mockResolvedValueOnce([
      {
        roleName: ROLE_NAMES.USER,
        permissionCode: PERMISSION_CODES.USERS_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.OWN,
        scopeRank: 10,
      },
    ]);
    const req = authenticatedRequest();

    await expect(guard.canActivate(createExecutionContext(req))).resolves.toBe(true);
    expect(rbacRepo.findRawRoleGrantsByUserId).toHaveBeenCalledWith(userId);
    expect(redis.setEx).toHaveBeenCalledTimes(1);
    expect(req.resolvedScopes).toEqual({
      [PERMISSION_CODES.USERS_READ]: {
        scope: SCOPE_CODES.OWN,
        rank: 10,
        matchedRole: ROLE_NAMES.USER,
      },
    });
  });
});
