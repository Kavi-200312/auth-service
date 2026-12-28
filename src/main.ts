import { NestFactory } from '@nestjs/core';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import { Logger } from 'nestjs-pino';
import { AppModule } from './app.module';
import { API_PREFIX } from './common/constants/auth.constants';
import { AppConfigService } from './config/config.service';

async function bootstrap(): Promise<void> {
  const app = await NestFactory.create(AppModule, { bufferLogs: true });
  const logger = app.get(Logger);
  const config = app.get(AppConfigService);

  app.useLogger(logger);
  app.use(helmet());
  app.use(cookieParser());
  app.enableCors({
    origin: [...config.corsAllowedOrigins],
    credentials: true,
  });
  app.setGlobalPrefix(API_PREFIX, {
    exclude: ['health/live', 'health/ready', '.well-known/jwks.json'],
  });
  app.enableShutdownHooks();

  await app.listen(config.port);
  logger.log(`auth-service listening on port ${config.port}`);
}

void bootstrap();
