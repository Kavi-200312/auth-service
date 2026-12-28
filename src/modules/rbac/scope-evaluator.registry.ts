import { Injectable } from '@nestjs/common';
import { ERROR_CODES } from '../../common/constants/error.constants';
import { AppException } from '../../common/errors/app.exception';
import { AllScopeEvaluator } from './evaluators/all.scope-evaluator';
import { OwnScopeEvaluator } from './evaluators/own.scope-evaluator';
import { TeamScopeEvaluator } from './evaluators/team.scope-evaluator';
import { EVALUATION_MODE, EVALUATION_REASON } from './rbac.constants';
import type {
  AccessibleUserIdsResult,
  ScopeEvaluationContext,
  ScopeEvaluationResult,
  ScopeEvaluator,
} from './rbac.types';

@Injectable()
export class ScopeEvaluatorRegistry {
  private readonly evaluators = new Map<string, ScopeEvaluator>();

  constructor(
    ownEvaluator: OwnScopeEvaluator,
    teamEvaluator: TeamScopeEvaluator,
    allEvaluator: AllScopeEvaluator,
  ) {
    this.register(ownEvaluator);
    this.register(teamEvaluator);
    this.register(allEvaluator);
  }

  register(evaluator: ScopeEvaluator): void {
    this.evaluators.set(evaluator.scopeCode, evaluator);
  }

  has(scopeCode: string): boolean {
    return this.evaluators.has(scopeCode);
  }

  get(scopeCode: string): ScopeEvaluator | undefined {
    return this.evaluators.get(scopeCode);
  }

  async evaluate(
    scopeCode: string,
    context: ScopeEvaluationContext,
  ): Promise<ScopeEvaluationResult> {
    const evaluator = this.evaluators.get(scopeCode);
    if (!evaluator) {
      // Dynamic custom scopes (e.g. `department`) are enforced by downstream services.
      return {
        allowed: true,
        evaluationMode: EVALUATION_MODE.EXTERNAL,
        reason: EVALUATION_REASON.EXTERNAL_SCOPE_DEFERRED,
      };
    }

    const allowed = await evaluator.evaluate(context);
    return {
      allowed,
      evaluationMode: EVALUATION_MODE.BUILT_IN,
      reason: allowed ? EVALUATION_REASON.GRANTED : EVALUATION_REASON.SCOPE_DENIED,
    };
  }

  async resolveAccessibleUserIds(
    actorId: string,
    scopeCode: string,
  ): Promise<AccessibleUserIdsResult> {
    const evaluator = this.evaluators.get(scopeCode);
    if (!evaluator) {
      throw new AppException(
        ERROR_CODES.ERR_FORBIDDEN,
        `Scope(${scopeCode}) has no registered evaluator`,
      );
    }
    return evaluator.resolveAccessibleUserIds(actorId);
  }
}
