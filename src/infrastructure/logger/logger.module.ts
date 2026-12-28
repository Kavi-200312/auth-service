import { randomUUID } from 'node:crypto';
import { Module } from '@nestjs/common';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { LoggerModule } from 'nestjs-pino';
import {
  HEADER_NAMES,
  MAX_REQUEST_ID_LENGTH,
  SAFE_REQUEST_ID_PATTERN,
} from '../../common/constants/auth.constants';
import { AppConfigService } from '../../config/config.service';

export const PINO_REDACT_PATHS: readonly string[] = [
  'req.headers.authorization',
  'req.headers.cookie',
  "res.headers['set-cookie']",
  'req.body.password',
  'req.body.currentPassword',
  'req.body.newPassword',
  'req.body.token',
  'req.body.refreshToken',
  '*.password',
  '*.currentPassword',
  '*.newPassword',
  '*.token',
  '*.refreshToken',
  '*.codeVerifier',
  '*.clientSecret',
  '*.apiKey',
];

function resolveOrCreateRequestId(req: IncomingMessage, res: ServerResponse): string {
  const incoming = req.headers[HEADER_NAMES.REQUEST_ID];
  const candidate = Array.isArray(incoming) ? incoming[0] : incoming;
  const requestId =
    typeof candidate === 'string' &&
    candidate.length > 0 &&
    candidate.length <= MAX_REQUEST_ID_LENGTH &&
    SAFE_REQUEST_ID_PATTERN.test(candidate)
      ? candidate
      : randomUUID();
  res.setHeader(HEADER_NAMES.REQUEST_ID, requestId);
  return requestId;
}

@Module({
  imports: [
    LoggerModule.forRootAsync({
      inject: [AppConfigService],
      useFactory: (config: AppConfigService) => ({
        pinoHttp: {
          level: config.logLevel,
          genReqId: resolveOrCreateRequestId,
          redact: {
            paths: [...PINO_REDACT_PATHS],
            censor: '[REDACTED]',
          },
          autoLogging: !config.isTest,
          transport:
            config.nodeEnv === 'development'
              ? {
                  target: 'pino-pretty',
                  options: { singleLine: true, colorize: true },
                }
              : undefined,
        },
      }),
    }),
  ],
})
export class AppLoggerModule {}
