import { NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import { Logger } from 'nestjs-pino';
import { cleanupOpenApiDoc } from 'nestjs-zod';
import { AppModule } from './app.module';
import { API_PREFIX, COOKIE_NAMES, HEADER_NAMES } from './common/constants/auth.constants';
import { AppConfigService } from './config/config.service';

async function bootstrap(): Promise<void> {
  const app = await NestFactory.create<NestExpressApplication>(AppModule, { bufferLogs: true });
  const logger = app.get(Logger);
  const config = app.get(AppConfigService);

  app.useLogger(logger);
  // Enable single-hop proxy IP trust in production behind reverse proxy/LB.
  if (config.isProduction) {
    app.set('trust proxy', 1);
  }
  app.use(helmet());
  app.use(cookieParser());
  app.enableCors({
    origin: [...config.corsAllowedOrigins],
    credentials: true,
    allowedHeaders: ['Content-Type', 'Authorization', HEADER_NAMES.CSRF_TOKEN, HEADER_NAMES.REQUEST_ID],
  });
  app.setGlobalPrefix(API_PREFIX, {
    exclude: ['health/live', 'health/ready', '.well-known/jwks.json'],
  });

  const swaggerConfig = new DocumentBuilder()
    .setTitle('auth-service API')
    .setDescription('Security-hardened Authentication & Authorization microservice')
    .setVersion('1.0.0')
    .addBearerAuth()
    .addCookieAuth(COOKIE_NAMES.ACCESS_TOKEN)
    .addApiKey({ type: 'apiKey', in: 'header', name: HEADER_NAMES.CSRF_TOKEN }, 'csrf-token')
    .build();
  const openApiDoc = cleanupOpenApiDoc(SwaggerModule.createDocument(app, swaggerConfig));
  SwaggerModule.setup('docs', app, openApiDoc);

  app.enableShutdownHooks();

  await app.listen(config.port);
  logger.log(`auth-service listening on port ${config.port}`);
}

void bootstrap();
