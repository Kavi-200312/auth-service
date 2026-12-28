import { Injectable } from '@nestjs/common';
import { ConfigService as NestConfigService } from '@nestjs/config';
import type { MailProvider } from '../common/constants/auth.constants';
import type { EnvConfig } from './env.schema';

@Injectable()
export class AppConfigService {
  constructor(private readonly config: NestConfigService<EnvConfig, true>) {}

  get nodeEnv(): EnvConfig['NODE_ENV'] {
    return this.config.get('NODE_ENV', { infer: true });
  }

  get isProduction(): boolean {
    return this.nodeEnv === 'production';
  }

  get isTest(): boolean {
    return this.nodeEnv === 'test';
  }

  get port(): number {
    return this.config.get('PORT', { infer: true });
  }

  get logLevel(): EnvConfig['LOG_LEVEL'] {
    return this.config.get('LOG_LEVEL', { infer: true });
  }

  get databaseUrl(): string {
    return this.config.get('DATABASE_URL', { infer: true });
  }

  get redisUrl(): string {
    return this.config.get('REDIS_URL', { infer: true });
  }

  get corsAllowedOrigins(): readonly string[] {
    return this.config.get('CORS_ALLOWED_ORIGINS', { infer: true });
  }

  get appBaseUrl(): string {
    return this.config.get('APP_BASE_URL', { infer: true });
  }

  get jwtKeyId(): string {
    return this.config.get('JWT_KEY_ID', { infer: true });
  }

  get jwtPrivateKeyPem(): string {
    return this.config.get('JWT_PRIVATE_KEY_PEM', { infer: true });
  }

  get jwtPublicKeyPem(): string {
    return this.config.get('JWT_PUBLIC_KEY_PEM', { infer: true });
  }

  get jwtPreviousKeyId(): string | undefined {
    return this.config.get('JWT_PREVIOUS_KEY_ID', { infer: true });
  }

  get jwtPreviousPublicKeyPem(): string | undefined {
    return this.config.get('JWT_PREVIOUS_PUBLIC_KEY_PEM', { infer: true });
  }

  get jwtIssuer(): string {
    return this.config.get('JWT_ISSUER', { infer: true });
  }

  get jwtAudience(): string {
    return this.config.get('JWT_AUDIENCE', { infer: true });
  }

  get mailProvider(): MailProvider {
    return this.config.get('MAIL_PROVIDER', { infer: true });
  }

  get mailFrom(): string {
    return this.config.get('MAIL_FROM', { infer: true });
  }

  get smtpHost(): string {
    return this.config.get('SMTP_HOST', { infer: true });
  }

  get smtpPort(): number {
    return this.config.get('SMTP_PORT', { infer: true });
  }

  get resendApiKey(): string | undefined {
    return this.config.get('RESEND_API_KEY', { infer: true });
  }

  get googleClientId(): string | undefined {
    return this.config.get('GOOGLE_CLIENT_ID', { infer: true });
  }

  get googleClientSecret(): string | undefined {
    return this.config.get('GOOGLE_CLIENT_SECRET', { infer: true });
  }

  get googleRedirectUri(): string | undefined {
    return this.config.get('GOOGLE_REDIRECT_URI', { infer: true });
  }

  get githubClientId(): string | undefined {
    return this.config.get('GITHUB_CLIENT_ID', { infer: true });
  }

  get githubClientSecret(): string | undefined {
    return this.config.get('GITHUB_CLIENT_SECRET', { infer: true });
  }

  get githubRedirectUri(): string | undefined {
    return this.config.get('GITHUB_REDIRECT_URI', { infer: true });
  }

  get oidcSuccessRedirectUrl(): string | undefined {
    return this.config.get('OIDC_SUCCESS_REDIRECT_URL', { infer: true });
  }
}
