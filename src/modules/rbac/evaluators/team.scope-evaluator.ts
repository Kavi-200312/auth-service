import { Injectable } from '@nestjs/common';
import { SCOPE_CODES } from '../../../common/constants/rbac.constants';
import { RbacRepository } from '../rbac.repository';
import type {
  AccessibleUserIdsResult,
  ScopeEvaluationContext,
  ScopeEvaluator,
} from '../rbac.types';

@Injectable()
export class TeamScopeEvaluator implements ScopeEvaluator {
  readonly scopeCode = SCOPE_CODES.TEAM;

  constructor(private readonly rbacRepository: RbacRepository) {}

  async evaluate(context: ScopeEvaluationContext): Promise<boolean> {
    return this.rbacRepository.hasSharedTeam(context.actorId, context.targetUserId);
  }

  async resolveAccessibleUserIds(actorId: string): Promise<AccessibleUserIdsResult> {
    return this.rbacRepository.findTeamPeerUserIds(actorId);
  }
}
