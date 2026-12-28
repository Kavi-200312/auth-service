import { Controller, Get } from '@nestjs/common';
import { Public } from '../../common/decorators/public.decorator';
import { SkipRateLimit } from '../../common/decorators/skip-rate-limit.decorator';
import { ERROR_CODES } from '../../common/constants/error.constants';
import { AppException } from '../../common/errors/app.exception';
import type { ErrorDetail, HealthProbeResult, LivenessResult } from '../../common/types/auth.types';
import { PrismaService } from '../../infrastructure/prisma/prisma.service';
import { RedisService } from '../../infrastructure/redis/redis.service';

// Health probes must bypass fail-closed Redis rate limiting so liveness checks stay up during outages.
@SkipRateLimit()
@Controller('health')
export class HealthController {
  constructor(
    private readonly prisma: PrismaService,
    private readonly redis: RedisService,
  ) {}

  @Public()
  @Get('live')
  live(): LivenessResult {
    return { status: 'ok' };
  }

  @Public()
  @Get('ready')
  async ready(): Promise<HealthProbeResult> {
    const [postgresResult, redisResult] = await Promise.allSettled([
      this.prisma.ping(),
      this.redis.ping(),
    ]);

    const postgresUp = postgresResult.status === 'fulfilled';
    const redisUp = redisResult.status === 'fulfilled' && redisResult.value === 'PONG';

    if (!postgresUp || !redisUp) {
      const details: ErrorDetail[] = [];
      if (!postgresUp) {
        details.push({ field: 'postgres', message: 'Database readiness check failed' });
      }
      if (!redisUp) {
        details.push({ field: 'redis', message: 'Redis readiness check failed' });
      }
      throw new AppException(
        ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
        'One or more dependencies are unavailable',
        details,
      );
    }

    return {
      status: 'ok',
      checks: {
        postgres: 'up',
        redis: 'up',
      },
    };
  }
}
