import type { INestApplication } from '@nestjs/common';
import { APP_FILTER } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { ERROR_CODES } from '../../src/common/constants/error.constants';
import { GlobalExceptionFilter } from '../../src/common/filters/global-exception.filter';
import { PrismaService } from '../../src/infrastructure/prisma/prisma.service';
import { RedisService } from '../../src/infrastructure/redis/redis.service';
import { HealthController } from '../../src/modules/health/health.controller';

describe('HealthController', () => {
  let app: INestApplication;
  const prismaMock = {
    ping: jest.fn<Promise<void>, []>(),
  };
  const redisMock = {
    ping: jest.fn<Promise<string>, []>(),
  };

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({
      controllers: [HealthController],
      providers: [
        { provide: PrismaService, useValue: prismaMock },
        { provide: RedisService, useValue: redisMock },
        { provide: APP_FILTER, useClass: GlobalExceptionFilter },
      ],
    }).compile();

    app = moduleRef.createNestApplication();
    await app.init();
  });

  afterAll(async () => {
    await app.close();
  });

  beforeEach(() => {
    prismaMock.ping.mockReset();
    redisMock.ping.mockReset();
  });

  it('GET /health/live returns 200 ok', async () => {
    const res = await request(app.getHttpServer()).get('/health/live').expect(200);
    expect(res.body).toEqual({ status: 'ok' });
  });

  it('GET /health/ready returns 200 when Postgres and Redis are up', async () => {
    prismaMock.ping.mockResolvedValue(undefined);
    redisMock.ping.mockResolvedValue('PONG');

    const res = await request(app.getHttpServer()).get('/health/ready').expect(200);
    expect(res.body).toEqual({
      status: 'ok',
      checks: { postgres: 'up', redis: 'up' },
    });
  });

  it('GET /health/ready returns 503 when Redis ping rejects', async () => {
    prismaMock.ping.mockResolvedValue(undefined);
    redisMock.ping.mockRejectedValue(new Error('ECONNREFUSED redis://internal:6379'));

    const res = await request(app.getHttpServer()).get('/health/ready').expect(503);
    expect(res.body.error.code).toBe(ERROR_CODES.ERR_SERVICE_UNAVAILABLE);
    expect(res.body.error.details).toEqual([
      { field: 'redis', message: 'Redis readiness check failed' },
    ]);
    expect(JSON.stringify(res.body)).not.toContain('ECONNREFUSED');
  });

  it('GET /health/ready returns 503 when Postgres ping rejects', async () => {
    prismaMock.ping.mockRejectedValue(new Error('connection terminated'));
    redisMock.ping.mockResolvedValue('PONG');

    const res = await request(app.getHttpServer()).get('/health/ready').expect(503);
    expect(res.body.error.code).toBe(ERROR_CODES.ERR_SERVICE_UNAVAILABLE);
    expect(res.body.error.details).toEqual([
      { field: 'postgres', message: 'Database readiness check failed' },
    ]);
  });
});
