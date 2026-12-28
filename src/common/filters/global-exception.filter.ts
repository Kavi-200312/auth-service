import {
  ArgumentsHost,
  Catch,
  ExceptionFilter,
  HttpException,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import type { Response } from 'express';
import { ZodValidationException } from 'nestjs-zod';
import { ZodError } from 'zod';
import {
  HEADER_NAMES,
  MAX_REQUEST_ID_LENGTH,
  SAFE_REQUEST_ID_PATTERN,
} from '../constants/auth.constants';
import { ERROR_CODES, ERROR_DEFINITIONS, type ErrorCode } from '../constants/error.constants';
import { AppException } from '../errors/app.exception';
import type {
  ErrorDetail,
  MappedExceptionResult,
  RequestWithUser,
} from '../types/auth.types';

@Catch()
export class GlobalExceptionFilter implements ExceptionFilter {
  private readonly logger = new Logger(GlobalExceptionFilter.name);

  catch(exception: unknown, host: ArgumentsHost): void {
    const ctx = host.switchToHttp();
    const request = ctx.getRequest<RequestWithUser>();
    const response = ctx.getResponse<Response>();
    const requestId = this.resolveRequestId(request);

    const { status, body } = this.mapException(exception, requestId);

    if (status >= HttpStatus.INTERNAL_SERVER_ERROR) {
      const errorMessage = exception instanceof Error ? exception.message : String(exception);
      const stack = exception instanceof Error ? exception.stack : undefined;
      this.logger.error({ requestId, err: errorMessage }, stack);
    }

    response.setHeader(HEADER_NAMES.REQUEST_ID, requestId);
    response.status(status).json(body);
  }

  private resolveRequestId(request: RequestWithUser): string {
    if (
      typeof request.id === 'string' &&
      request.id.length > 0 &&
      request.id.length <= MAX_REQUEST_ID_LENGTH &&
      SAFE_REQUEST_ID_PATTERN.test(request.id)
    ) {
      return request.id;
    }
    const header = request.headers?.[HEADER_NAMES.REQUEST_ID];
    const candidate = Array.isArray(header) ? header[0] : header;
    if (
      typeof candidate === 'string' &&
      candidate.length > 0 &&
      candidate.length <= MAX_REQUEST_ID_LENGTH &&
      SAFE_REQUEST_ID_PATTERN.test(candidate)
    ) {
      return candidate;
    }
    return 'unknown';
  }

  private mapException(exception: unknown, requestId: string): MappedExceptionResult {
    if (exception instanceof AppException) {
      return {
        status: exception.getStatus(),
        body: {
          error: {
            code: exception.code,
            message: exception.message,
            requestId,
            details: exception.details,
          },
        },
      };
    }

    if (exception instanceof ZodValidationException) {
      const zodError = exception.getZodError();
      const details = this.extractZodDetails(zodError);
      return {
        status: ERROR_DEFINITIONS[ERROR_CODES.ERR_VALIDATION_FAILED].status,
        body: {
          error: {
            code: ERROR_CODES.ERR_VALIDATION_FAILED,
            message: ERROR_DEFINITIONS[ERROR_CODES.ERR_VALIDATION_FAILED].message,
            requestId,
            details,
          },
        },
      };
    }

    if (exception instanceof HttpException) {
      const status = exception.getStatus();
      const code = this.mapHttpStatusToCode(status);
      const response = exception.getResponse();
      const message =
        typeof response === 'string'
          ? response
          : typeof response === 'object' &&
              response !== null &&
              'message' in response &&
              typeof response.message === 'string'
            ? response.message
            : ERROR_DEFINITIONS[code].message;

      return {
        status,
        body: {
          error: {
            code,
            message,
            requestId,
            details: [],
          },
        },
      };
    }

    // Never leak raw SQL, Prisma internals, or stack traces on unexpected errors.
    return {
      status: ERROR_DEFINITIONS[ERROR_CODES.ERR_INTERNAL].status,
      body: {
        error: {
          code: ERROR_CODES.ERR_INTERNAL,
          message: ERROR_DEFINITIONS[ERROR_CODES.ERR_INTERNAL].message,
          requestId,
          details: [],
        },
      },
    };
  }

  private extractZodDetails(error: unknown): readonly ErrorDetail[] {
    if (error instanceof ZodError) {
      return error.issues.map((issue) => ({
        field: issue.path.join('.'),
        message: issue.message,
      }));
    }
    if (
      typeof error === 'object' &&
      error !== null &&
      'issues' in error &&
      Array.isArray(error.issues)
    ) {
      return error.issues.map((issue: unknown) => {
        if (typeof issue === 'object' && issue !== null) {
          const path =
            'path' in issue && Array.isArray(issue.path) ? issue.path.join('.') : undefined;
          const message =
            'message' in issue && typeof issue.message === 'string'
              ? issue.message
              : 'Invalid value';
          return path !== undefined ? { field: path, message } : { message };
        }
        return { message: 'Invalid value' };
      });
    }
    return [];
  }

  private mapHttpStatusToCode(status: number): ErrorCode {
    switch (status) {
      case HttpStatus.BAD_REQUEST:
        return ERROR_CODES.ERR_VALIDATION_FAILED;
      case HttpStatus.UNAUTHORIZED:
        return ERROR_CODES.ERR_UNAUTHORIZED;
      case HttpStatus.FORBIDDEN:
        return ERROR_CODES.ERR_FORBIDDEN;
      case HttpStatus.NOT_FOUND:
        return ERROR_CODES.ERR_NOT_FOUND;
      case HttpStatus.CONFLICT:
        return ERROR_CODES.ERR_CONFLICT;
      case HttpStatus.TOO_MANY_REQUESTS:
        return ERROR_CODES.ERR_RATE_LIMITED;
      case HttpStatus.SERVICE_UNAVAILABLE:
        return ERROR_CODES.ERR_SERVICE_UNAVAILABLE;
      default:
        return status >= HttpStatus.BAD_REQUEST && status < HttpStatus.INTERNAL_SERVER_ERROR
          ? ERROR_CODES.ERR_VALIDATION_FAILED
          : ERROR_CODES.ERR_INTERNAL;
    }
  }
}
