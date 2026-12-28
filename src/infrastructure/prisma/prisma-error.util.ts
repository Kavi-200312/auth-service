import { Prisma } from '@prisma/client';
import { ERROR_CODES, PRISMA_ERROR_CODES } from '../../common/constants/error.constants';
import { AppException } from '../../common/errors/app.exception';

export function translatePrismaError(error: unknown): AppException | null {
  if (!(error instanceof Prisma.PrismaClientKnownRequestError)) {
    return null;
  }

  switch (error.code) {
    case PRISMA_ERROR_CODES.UNIQUE_CONSTRAINT:
      return new AppException(ERROR_CODES.ERR_CONFLICT);
    case PRISMA_ERROR_CODES.RECORD_NOT_FOUND:
      return new AppException(ERROR_CODES.ERR_NOT_FOUND);
    default:
      return null;
  }
}
