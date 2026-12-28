import { Injectable } from '@nestjs/common';
import { SCOPE_CODES } from '../../../common/constants/rbac.constants';
import type {
  AccessibleUserIdsResult,
  ScopeEvaluationContext,
  ScopeEvaluator,
} from '../rbac.types';

@Injectable()
export class AllScopeEvaluator implements ScopeEvaluator {
  readonly scopeCode = SCOPE_CODES.ALL;

  async evaluate(_context: ScopeEvaluationContext): Promise<boolean> {
    return true;
  }

  async resolveAccessibleUserIds(_actorId: string): Promise<AccessibleUserIdsResult> {
    return 'ALL';
  }
}
