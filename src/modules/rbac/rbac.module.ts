import { Module } from '@nestjs/common';
import { AllScopeEvaluator } from './evaluators/all.scope-evaluator';
import { OwnScopeEvaluator } from './evaluators/own.scope-evaluator';
import { TeamScopeEvaluator } from './evaluators/team.scope-evaluator';
import { RbacController } from './rbac.controller';
import { RbacRepository } from './rbac.repository';
import { RbacService } from './rbac.service';
import { ScopeEvaluatorRegistry } from './scope-evaluator.registry';

@Module({
  controllers: [RbacController],
  providers: [
    RbacRepository,
    OwnScopeEvaluator,
    TeamScopeEvaluator,
    AllScopeEvaluator,
    ScopeEvaluatorRegistry,
    RbacService,
  ],
  exports: [RbacService, RbacRepository, ScopeEvaluatorRegistry],
})
export class RbacModule {}
