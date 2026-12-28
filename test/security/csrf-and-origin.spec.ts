import { Controller, Post, type INestApplication } from '@nestjs/common';
import { APP_FILTER, APP_GUARD } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import cookieParser from 'cookie-parser';
import request from 'supertest';
import { COOKIE_NAMES, HEADER_NAMES } from '../../src/common/constants/auth.constants';
import { ERROR_CODES } from '../../src/common/constants/error.constants';
import { SkipCsrf } from '../../src/common/decorators/skip-csrf.decorator';
import { GlobalExceptionFilter } from '../../src/common/filters/global-exception.filter';
import { CsrfGuard } from '../../src/common/guards/csrf.guard';
import { AppConfigService } from '../../src/config/config.service';

@Controller('api/v1/auth')
class CsrfProbeController {
  @Post('logout')
  logout(): { ok: true } {
    return { ok: true };
  }

  @SkipCsrf()
  @Post('login')
  login(): { ok: true } {
    return { ok: true };
  }
}

describe('Security: CSRF double-submit and Origin enforcement', () => {
  const ALLOWED_ORIGIN = 'http://localhost:3000';
  const CSRF_TOKEN = 'csrf-token-value-1234567890abcdef';
  let app: INestApplication;

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({
      controllers: [CsrfProbeController],
      providers: [
        {
          provide: AppConfigService,
          useValue: { corsAllowedOrigins: [ALLOWED_ORIGIN] },
        },
        { provide: APP_GUARD, useClass: CsrfGuard },
        { provide: APP_FILTER, useClass: GlobalExceptionFilter },
      ],
    }).compile();

    app = moduleRef.createNestApplication();
    app.use(cookieParser());
    await app.init();
  });

  afterAll(async () => {
    await app.close();
  });

  it('rejects cookie mutation without X-CSRF-Token with 403 ERR_CSRF_INVALID', async () => {
    const res = await request(app.getHttpServer())
      .post('/api/v1/auth/logout')
      .set('Origin', ALLOWED_ORIGIN)
      .set('Cookie', `${COOKIE_NAMES.ACCESS_TOKEN}=jwt; ${COOKIE_NAMES.CSRF_TOKEN}=${CSRF_TOKEN}`)
      .expect(403);

    expect(res.body.error.code).toBe(ERROR_CODES.ERR_CSRF_INVALID);
  });

  it('rejects wrong-length and mismatched X-CSRF-Token safely with 403 ERR_CSRF_INVALID', async () => {
    const shortRes = await request(app.getHttpServer())
      .post('/api/v1/auth/logout')
      .set('Origin', ALLOWED_ORIGIN)
      .set(HEADER_NAMES.CSRF_TOKEN, 'short')
      .set('Cookie', `${COOKIE_NAMES.ACCESS_TOKEN}=jwt; ${COOKIE_NAMES.CSRF_TOKEN}=${CSRF_TOKEN}`)
      .expect(403);
    expect(shortRes.body.error.code).toBe(ERROR_CODES.ERR_CSRF_INVALID);

    const sameLenWrong = `${CSRF_TOKEN.slice(0, -1)}Z`;
    const mismatchRes = await request(app.getHttpServer())
      .post('/api/v1/auth/logout')
      .set('Origin', ALLOWED_ORIGIN)
      .set(HEADER_NAMES.CSRF_TOKEN, sameLenWrong)
      .set('Cookie', `${COOKIE_NAMES.ACCESS_TOKEN}=jwt; ${COOKIE_NAMES.CSRF_TOKEN}=${CSRF_TOKEN}`)
      .expect(403);
    expect(mismatchRes.body.error.code).toBe(ERROR_CODES.ERR_CSRF_INVALID);
  });

  it('rejects spoofed Origin and Origin: null even on @SkipCsrf() routes', async () => {
    const spoofed = await request(app.getHttpServer())
      .post('/api/v1/auth/login')
      .set('Origin', 'https://evil.example')
      .expect(403);
    expect(spoofed.body.error.code).toBe(ERROR_CODES.ERR_CSRF_INVALID);

    const nullOrigin = await request(app.getHttpServer())
      .post('/api/v1/auth/login')
      .set('Origin', 'null')
      .expect(403);
    expect(nullOrigin.body.error.code).toBe(ERROR_CODES.ERR_CSRF_INVALID);
  });

  it('allows cookie mutation with allowed Origin and matching double-submit token', async () => {
    const res = await request(app.getHttpServer())
      .post('/api/v1/auth/logout')
      .set('Origin', ALLOWED_ORIGIN)
      .set(HEADER_NAMES.CSRF_TOKEN, CSRF_TOKEN)
      .set('Cookie', `${COOKIE_NAMES.ACCESS_TOKEN}=jwt; ${COOKIE_NAMES.CSRF_TOKEN}=${CSRF_TOKEN}`)
      .expect(201);

    expect(res.body).toEqual({ ok: true });
  });

  it('bypasses CSRF only for pure Authorization: Bearer requests without auth cookies', async () => {
    await request(app.getHttpServer())
      .post('/api/v1/auth/logout')
      .set(HEADER_NAMES.AUTHORIZATION, 'Bearer valid.jwt.token')
      .expect(201);

    const mixedRes = await request(app.getHttpServer())
      .post('/api/v1/auth/logout')
      .set(HEADER_NAMES.AUTHORIZATION, 'Bearer valid.jwt.token')
      .set('Cookie', `${COOKIE_NAMES.ACCESS_TOKEN}=cookie-jwt; ${COOKIE_NAMES.CSRF_TOKEN}=${CSRF_TOKEN}`)
      .expect(403);
    expect(mixedRes.body.error.code).toBe(ERROR_CODES.ERR_CSRF_INVALID);
  });
});
