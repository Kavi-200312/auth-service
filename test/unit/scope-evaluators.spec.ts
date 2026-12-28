import { ERROR_CODES } from '@/common/constants/error.constants';
import { SCOPE_CODES } from '@/common/constants/rbac.constants';
import { AppException } from '@/common/errors/app.exception';
import { AllScopeEvaluator } from '@/modules/rbac/evaluators/all.scope-evaluator';
import { OwnScopeEvaluator } from '@/modules/rbac/evaluators/own.scope-evaluator';
import { TeamScopeEvaluator } from '@/modules/rbac/evaluators/team.scope-evaluator';
import { EVALUATION_MODE, EVALUATION_REASON } from '@/modules/rbac/rbac.constants';
import type { RbacRepository } from '@/modules/rbac/rbac.repository';
import type { ScopeEvaluator } from '@/modules/rbac/rbac.types';
import { ScopeEvaluatorRegistry } from '@/modules/rbac/scope-evaluator.registry';

describe('ScopeEvaluators & ScopeEvaluatorRegistry', () => {
  const actorId = '11111111-1111-4111-8111-111111111111';
  const peerId = '22222222-2222-4222-8222-222222222222';
  const outsiderId = '33333333-3333-4333-8333-333333333333';

  let mockRepo: jest.Mocked<Pick<RbacRepository, 'hasSharedTeam' | 'findTeamPeerUserIds'>>;
  let registry: ScopeEvaluatorRegistry;

  beforeEach(() => {
    mockRepo = {
      hasSharedTeam: jest.fn(),
      findTeamPeerUserIds: jest.fn(),
    };

    const own = new OwnScopeEvaluator();
    const team = new TeamScopeEvaluator(mockRepo as unknown as RbacRepository);
    const all = new AllScopeEvaluator();
    registry = new ScopeEvaluatorRegistry(own, team, all);
  });

  describe('own scope', () => {
    it('allows matching actorId and denies another user', async () => {
      await expect(
        registry.evaluate(SCOPE_CODES.OWN, { actorId, targetUserId: actorId }),
      ).resolves.toEqual({
        allowed: true,
        evaluationMode: EVALUATION_MODE.BUILT_IN,
        reason: EVALUATION_REASON.GRANTED,
      });

      await expect(
        registry.evaluate(SCOPE_CODES.OWN, { actorId, targetUserId: outsiderId }),
      ).resolves.toEqual({
        allowed: false,
        evaluationMode: EVALUATION_MODE.BUILT_IN,
        reason: EVALUATION_REASON.SCOPE_DENIED,
      });
    });

    it('resolves accessible user IDs to only the actor', async () => {
      await expect(registry.resolveAccessibleUserIds(actorId, SCOPE_CODES.OWN)).resolves.toEqual([
        actorId,
      ]);
    });
  });

  describe('team scope', () => {
    it('grants access when repository reports a shared team and denies otherwise', async () => {
      mockRepo.hasSharedTeam.mockResolvedValueOnce(true).mockResolvedValueOnce(false);

      await expect(
        registry.evaluate(SCOPE_CODES.TEAM, { actorId, targetUserId: peerId }),
      ).resolves.toEqual({
        allowed: true,
        evaluationMode: EVALUATION_MODE.BUILT_IN,
        reason: EVALUATION_REASON.GRANTED,
      });

      await expect(
        registry.evaluate(SCOPE_CODES.TEAM, { actorId, targetUserId: outsiderId }),
      ).resolves.toEqual({
        allowed: false,
        evaluationMode: EVALUATION_MODE.BUILT_IN,
        reason: EVALUATION_REASON.SCOPE_DENIED,
      });

      expect(mockRepo.hasSharedTeam).toHaveBeenNthCalledWith(1, actorId, peerId);
      expect(mockRepo.hasSharedTeam).toHaveBeenNthCalledWith(2, actorId, outsiderId);
    });

    it('resolves accessible user IDs via team peer lookup', async () => {
      mockRepo.findTeamPeerUserIds.mockResolvedValueOnce([actorId, peerId]);

      await expect(registry.resolveAccessibleUserIds(actorId, SCOPE_CODES.TEAM)).resolves.toEqual([
        actorId,
        peerId,
      ]);
      expect(mockRepo.findTeamPeerUserIds).toHaveBeenCalledWith(actorId);
    });
  });

  describe('all scope', () => {
    it('allows any target user and returns ALL for list queries', async () => {
      await expect(
        registry.evaluate(SCOPE_CODES.ALL, { actorId, targetUserId: outsiderId }),
      ).resolves.toEqual({
        allowed: true,
        evaluationMode: EVALUATION_MODE.BUILT_IN,
        reason: EVALUATION_REASON.GRANTED,
      });

      await expect(registry.resolveAccessibleUserIds(actorId, SCOPE_CODES.ALL)).resolves.toBe(
        'ALL',
      );
    });
  });

  describe('dynamic unregistered scopes', () => {
    it('returns external evaluation mode for evaluate() on custom scope', async () => {
      await expect(
        registry.evaluate('department', { actorId, targetUserId: peerId }),
      ).resolves.toEqual({
        allowed: true,
        evaluationMode: EVALUATION_MODE.EXTERNAL,
        reason: EVALUATION_REASON.EXTERNAL_SCOPE_DEFERRED,
      });
    });

    it('fails closed on resolveAccessibleUserIds() for unregistered scope', async () => {
      await expect(registry.resolveAccessibleUserIds(actorId, 'department')).rejects.toMatchObject({
        code: ERROR_CODES.ERR_FORBIDDEN,
      });
      await expect(registry.resolveAccessibleUserIds(actorId, 'department')).rejects.toBeInstanceOf(
        AppException,
      );
    });

    it('allows registering a custom scope evaluator at runtime', async () => {
      const customEvaluator: ScopeEvaluator = {
        scopeCode: 'department',
        evaluate: jest.fn().mockResolvedValue(true),
        resolveAccessibleUserIds: jest.fn().mockResolvedValue([actorId, peerId]),
      };

      registry.register(customEvaluator);

      await expect(
        registry.evaluate('department', { actorId, targetUserId: peerId }),
      ).resolves.toEqual({
        allowed: true,
        evaluationMode: EVALUATION_MODE.BUILT_IN,
        reason: EVALUATION_REASON.GRANTED,
      });
      await expect(registry.resolveAccessibleUserIds(actorId, 'department')).resolves.toEqual([
        actorId,
        peerId,
      ]);
    });
  });
});
