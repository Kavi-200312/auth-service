import { Injectable } from '@nestjs/common';
import { SCOPE_CODES } from '../../../common/constants/rbac.constants';
import type {
  AccessibleUserIdsResult,
  ScopeEvaluationContext,
  ScopeEvaluator,
} from '../rbac.types';

@Injectable()
export class OwnScopeEvaluator implements ScopeEvaluator {
  readonly scopeCode = SCOPE_CODES.OWN;

  async evaluate(context: ScopeEvaluationContext): Promise<boolean> {
    return context.targetUserId === context.actorId;
  }

  async resolveAccessibleUserIds(actorId: string): Promise<AccessibleUserIdsResult> {
    return [actorId];
  }
}
