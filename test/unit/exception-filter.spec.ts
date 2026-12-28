import type { ArgumentsHost } from '@nestjs/common';
import { HttpException, HttpStatus, Logger } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { ZodValidationException } from 'nestjs-zod';
import { z } from 'zod';
import { HEADER_NAMES } from '../../src/common/constants/auth.constants';
import { ERROR_CODES } from '../../src/common/constants/error.constants';
import { AppException } from '../../src/common/errors/app.exception';
import { GlobalExceptionFilter } from '../../src/common/filters/global-exception.filter';
import { translatePrismaError } from '../../src/infrastructure/prisma/prisma-error.util';

interface MockResponse {
  setHeader: jest.Mock;
  status: jest.Mock;
  json: jest.Mock;
}

function createHost(requestId = 'req-test-123'): { host: ArgumentsHost; res: MockResponse } {
  const res: MockResponse = {
    setHeader: jest.fn(),
    status: jest.fn().mockReturnThis(),
    json: jest.fn(),
  };
  const req = {
    id: requestId,
    headers: {},
  };

  const host = {
    switchToHttp: () => ({
      getRequest: () => req,
      getResponse: () => res,
    }),
  } as unknown as ArgumentsHost;

  return { host, res };
}

describe('GlobalExceptionFilter', () => {
  const filter = new GlobalExceptionFilter();

  beforeEach(() => {
    jest.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);
  });

  it('maps AppException to standard error envelope with exact code and status', () => {
    const { host, res } = createHost('req-app-1');
    const exception = new AppException(ERROR_CODES.ERR_FORBIDDEN, 'Access denied', [
      { field: 'scope', message: 'team scope required' },
    ]);

    filter.catch(exception, host);

    expect(res.setHeader).toHaveBeenCalledWith(HEADER_NAMES.REQUEST_ID, 'req-app-1');
    expect(res.status).toHaveBeenCalledWith(HttpStatus.FORBIDDEN);
    expect(res.json).toHaveBeenCalledWith({
      error: {
        code: ERROR_CODES.ERR_FORBIDDEN,
        message: 'Access denied',
        requestId: 'req-app-1',
        details: [{ field: 'scope', message: 'team scope required' }],
      },
    });
  });

  it('rejects unsafe characters in x-request-id header when falling back to headers', () => {
    const res: MockResponse = {
      setHeader: jest.fn(),
      status: jest.fn().mockReturnThis(),
      json: jest.fn(),
    };
    const host = {
      switchToHttp: () => ({
        getRequest: () => ({ headers: { 'x-request-id': 'bad\r\nheader' } }),
        getResponse: () => res,
      }),
    } as unknown as ArgumentsHost;

    filter.catch(new AppException(ERROR_CODES.ERR_UNAUTHORIZED), host);

    expect(res.setHeader).toHaveBeenCalledWith(HEADER_NAMES.REQUEST_ID, 'unknown');
  });

  it('maps unhandled 4xx HttpException without reporting ERR_INTERNAL', () => {
    const { host, res } = createHost('req-415');

    filter.catch(new HttpException('Unsupported Media Type', HttpStatus.UNSUPPORTED_MEDIA_TYPE), host);

    expect(res.status).toHaveBeenCalledWith(HttpStatus.UNSUPPORTED_MEDIA_TYPE);
    expect(res.json).toHaveBeenCalledWith(
      expect.objectContaining({
        error: expect.objectContaining({
          code: ERROR_CODES.ERR_VALIDATION_FAILED,
        }),
      }),
    );
  });

  it('maps ZodValidationException to 400 ERR_VALIDATION_FAILED with field details', () => {
    const { host, res } = createHost('req-zod-1');
    const schema = z.object({ email: z.string().email() });
    const parsed = schema.safeParse({ email: 'not-an-email' });
    if (parsed.success) {
      throw new Error('Expected schema validation failure');
    }

    filter.catch(new ZodValidationException(parsed.error), host);

    expect(res.status).toHaveBeenCalledWith(HttpStatus.BAD_REQUEST);
    expect(res.json).toHaveBeenCalledWith({
      error: {
        code: ERROR_CODES.ERR_VALIDATION_FAILED,
        message: 'Validation failed',
        requestId: 'req-zod-1',
        details: [{ field: 'email', message: expect.any(String) }],
      },
    });
  });

  it('sanitizes unexpected errors containing SQL details to 500 ERR_INTERNAL', () => {
    const { host, res } = createHost('req-err-1');
    const leakedError = new Error('SELECT password_hash FROM users WHERE email = $1 failed');

    filter.catch(leakedError, host);

    expect(res.status).toHaveBeenCalledWith(HttpStatus.INTERNAL_SERVER_ERROR);
    const payload = res.json.mock.calls[0]?.[0];
    expect(payload).toEqual({
      error: {
        code: ERROR_CODES.ERR_INTERNAL,
        message: 'Internal server error',
        requestId: 'req-err-1',
        details: [],
      },
    });
    expect(JSON.stringify(payload)).not.toContain('SELECT');
    expect(JSON.stringify(payload)).not.toContain('password_hash');
  });
});

describe('translatePrismaError', () => {
  it('translates P2002 to 409 ERR_CONFLICT', () => {
    const err = new Prisma.PrismaClientKnownRequestError('Unique failed', {
      code: 'P2002',
      clientVersion: '6.0.0',
    });

    const mapped = translatePrismaError(err);
    expect(mapped).toBeInstanceOf(AppException);
    expect(mapped?.code).toBe(ERROR_CODES.ERR_CONFLICT);
    expect(mapped?.getStatus()).toBe(HttpStatus.CONFLICT);
  });

  it('translates P2025 to 404 ERR_NOT_FOUND', () => {
    const err = new Prisma.PrismaClientKnownRequestError('Not found', {
      code: 'P2025',
      clientVersion: '6.0.0',
    });

    const mapped = translatePrismaError(err);
    expect(mapped).toBeInstanceOf(AppException);
    expect(mapped?.code).toBe(ERROR_CODES.ERR_NOT_FOUND);
    expect(mapped?.getStatus()).toBe(HttpStatus.NOT_FOUND);
  });

  it('returns null for unknown errors', () => {
    expect(translatePrismaError(new Error('other'))).toBeNull();
  });
});
