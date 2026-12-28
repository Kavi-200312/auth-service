import { HttpException } from '@nestjs/common';
import { ERROR_DEFINITIONS, type ErrorCode } from '../constants/error.constants';
import type { ErrorDetail } from '../types/auth.types';

export class AppException extends HttpException {
  readonly code: ErrorCode;
  readonly details: readonly ErrorDetail[];

  constructor(code: ErrorCode, message?: string, details: readonly ErrorDetail[] = []) {
    const definition = ERROR_DEFINITIONS[code];
    const resolvedMessage = message ?? definition.message;
    super({ code, message: resolvedMessage, details }, definition.status);
    this.code = code;
    this.details = details;
  }
}
