import type { NestExpressApplication } from '@nestjs/platform-express';
import { Test } from '@nestjs/testing';
import helmet from 'helmet';
import request from 'supertest';
import { API_PREFIX, COOKIE_NAMES } from '../src/common/constants/auth.constants';
import { AuditController } from '../src/modules/audit/audit.controller';
import { AuthController } from '../src/modules/auth/auth.controller';
import { HealthController } from '../src/modules/health/health.controller';
import { configureOpenApi } from '../src/openapi';

describe('OpenAPI', () => {
  let app: NestExpressApplication;

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({
      controllers: [AuditController, AuthController, HealthController],
    }).useMocker(() => ({})).compile();
    app = moduleRef.createNestApplication<NestExpressApplication>();
    app.use(helmet());
    app.setGlobalPrefix(API_PREFIX, {
      exclude: ['health/live', 'health/ready', '.well-known/jwks.json'],
    });
    configureOpenApi(app);
    await app.init();
  });

  afterAll(async () => app.close());

  it('generates valid security references and login fields', async () => {
    const { body } = await request(app.getHttpServer()).get('/docs-json').expect(200);
    expect(body.paths['/health/live']).toBeDefined();
    expect(body.paths['/api/v1/auth/login'].post.requestBody.content['application/json'].schema.$ref)
      .toBe('#/components/schemas/LoginDto');
    expect(body.components.schemas.LoginDto.required).toEqual(expect.arrayContaining(['email', 'password']));
    const schemes = body.components.securitySchemes;
    expect(schemes.cookie.name).toBe(COOKIE_NAMES.ACCESS_TOKEN);
    for (const path of Object.values(body.paths)) {
      for (const operation of Object.values(path as object)) {
        for (const requirement of operation.security ?? []) {
          for (const key of Object.keys(requirement)) {
            expect(Object.keys(schemes)).toContain(key);
          }
        }
      }
    }
    await request(app.getHttpServer()).get('/docs-yaml').expect(200);
  });

  it('scopes Scalar and its nonce to the docs page', async () => {
    const server = request(app.getHttpServer());
    const nonces = new Set<string>();
    for (const url of ['/docs', '/docs/']) {
      const response = await server.get(url).expect(200);
      expect(response.text).toContain('Scalar.createApiReference');
      expect(response.text).toContain('/docs-json');
      const nonce = response.text.match(/nonce="([^"]+)"/)?.[1];
      expect(nonce).toBeTruthy();
      expect(response.headers['content-security-policy']).toContain(`'nonce-${nonce}'`);
      nonces.add(nonce!);
    }
    expect(nonces.size).toBe(2);
    const health = await server.get('/health/live').expect(200);
    expect(health.headers['content-security-policy']).toContain("script-src 'self';");
    await server.get('/docs/unknown').expect(404);
  });
});
