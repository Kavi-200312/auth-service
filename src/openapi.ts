import type { NestExpressApplication } from '@nestjs/platform-express';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import { apiReference } from '@scalar/nestjs-api-reference';
import { randomBytes } from 'node:crypto';
import type { Express } from 'express';
import helmet from 'helmet';
import { cleanupOpenApiDoc } from 'nestjs-zod';
import { COOKIE_NAMES, HEADER_NAMES } from './common/constants/auth.constants';

export function configureOpenApi(app: NestExpressApplication): void {
  const swaggerConfig = new DocumentBuilder()
    .setTitle('auth-service API')
    .setDescription('Security-hardened Authentication & Authorization microservice')
    .setVersion('1.0.0')
    .addBearerAuth()
    .addCookieAuth(COOKIE_NAMES.ACCESS_TOKEN)
    .addApiKey({ type: 'apiKey', in: 'header', name: HEADER_NAMES.CSRF_TOKEN }, 'csrf-token')
    .build();
  const openApiDoc = cleanupOpenApiDoc(SwaggerModule.createDocument(app, swaggerConfig));
  SwaggerModule.setup('docs', app, openApiDoc, { ui: false });
  const server: Express = app.getHttpAdapter().getInstance();
  server.get('/docs', (req, res, next) => {
    const nonce = randomBytes(16).toString('base64');
    const policy = helmet.contentSecurityPolicy({
      directives: {
        scriptSrc: ["'self'", 'https://cdn.jsdelivr.net', `'nonce-${nonce}'`],
        fontSrc: ["'self'", 'data:', 'https://fonts.scalar.com'],
      },
    });
    policy(req, res, (error) => {
      if (error) {
        next(error);
        return;
      }
      apiReference({
        url: '/docs-json',
        cdn: 'https://cdn.jsdelivr.net/npm/@scalar/api-reference@1.89.0',
        nonce,
      })(req, res);
    });
  });
}
