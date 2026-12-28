import { parseEnv } from '../../src/config/env.schema';

const BASE_ENV: Record<string, string> = {
  NODE_ENV: 'test',
  PORT: '3000',
  DATABASE_URL: 'postgresql://auth:pass@localhost:5432/auth_service',
  REDIS_URL: 'redis://localhost:6379',
  CORS_ALLOWED_ORIGINS: 'http://localhost:3000, https://app.example.com',
  JWT_KEY_ID: 'key-1',
  JWT_PRIVATE_KEY_PEM: '-----BEGIN PRIVATE KEY-----\\nABC\\n-----END PRIVATE KEY-----',
  JWT_PUBLIC_KEY_PEM: '-----BEGIN PUBLIC KEY-----\\nXYZ\\n-----END PUBLIC KEY-----',
  JWT_ISSUER: 'http://localhost:3000',
  JWT_AUDIENCE: 'auth-service-clients',
  MAIL_PROVIDER: 'memory',
};

describe('envSchema', () => {
  it('parses valid config and normalizes origins and PEM newlines', () => {
    const config = parseEnv(BASE_ENV);

    expect(config.PORT).toBe(3000);
    expect(config.CORS_ALLOWED_ORIGINS).toEqual([
      'http://localhost:3000',
      'https://app.example.com',
    ]);
    expect(config.JWT_PRIVATE_KEY_PEM).toContain('\nABC\n');
    expect(config.JWT_PUBLIC_KEY_PEM).toContain('\nXYZ\n');
    expect(config.MAIL_PROVIDER).toBe('memory');
  });

  it('rejects missing DATABASE_URL', () => {
    const raw = { ...BASE_ENV };
    delete raw.DATABASE_URL;

    expect(() => parseEnv(raw)).toThrow(/DATABASE_URL/);
  });

  it('rejects non-PostgreSQL DATABASE_URL', () => {
    expect(() => parseEnv({ ...BASE_ENV, DATABASE_URL: 'mysql://localhost:3306/app' })).toThrow(
      /PostgreSQL/,
    );
  });

  it('rejects missing REDIS_URL', () => {
    const raw = { ...BASE_ENV };
    delete raw.REDIS_URL;

    expect(() => parseEnv(raw)).toThrow(/REDIS_URL/);
  });

  it('rejects invalid MAIL_PROVIDER', () => {
    expect(() => parseEnv({ ...BASE_ENV, MAIL_PROVIDER: 'sendgrid' })).toThrow(/MAIL_PROVIDER/);
  });

  it('rejects missing RESEND_API_KEY when MAIL_PROVIDER is resend', () => {
    expect(() => parseEnv({ ...BASE_ENV, MAIL_PROVIDER: 'resend' })).toThrow(/RESEND_API_KEY/);
  });

  it('accepts MAIL_PROVIDER=resend when RESEND_API_KEY is supplied', () => {
    const config = parseEnv({
      ...BASE_ENV,
      MAIL_PROVIDER: 'resend',
      RESEND_API_KEY: 're_test_key',
    });

    expect(config.RESEND_API_KEY).toBe('re_test_key');
  });

  it('rejects partial previous JWT rotation key configuration', () => {
    expect(() => parseEnv({ ...BASE_ENV, JWT_PREVIOUS_KEY_ID: 'key-0' })).toThrow(
      /JWT_PREVIOUS_PUBLIC_KEY_PEM/,
    );
    expect(() =>
      parseEnv({
        ...BASE_ENV,
        JWT_PREVIOUS_PUBLIC_KEY_PEM: '-----BEGIN PUBLIC KEY-----\\nOLD\\n-----END PUBLIC KEY-----',
      }),
    ).toThrow(/JWT_PREVIOUS_KEY_ID/);
  });
});
