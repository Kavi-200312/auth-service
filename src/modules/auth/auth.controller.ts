import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Post,
  Req,
  Res,
} from '@nestjs/common';
import { ApiTags } from '@nestjs/swagger';
import type { Request, Response } from 'express';
import { COOKIE_NAMES, RATE_LIMIT_TIERS } from '../../common/constants/auth.constants';
import { ERROR_CODES } from '../../common/constants/error.constants';
import { CurrentUser } from '../../common/decorators/current-user.decorator';
import { Public } from '../../common/decorators/public.decorator';
import { RateLimit } from '../../common/decorators/rate-limit.decorator';
import { SkipCsrf } from '../../common/decorators/skip-csrf.decorator';
import { AppException } from '../../common/errors/app.exception';
import type { AuthenticatedUser } from '../../common/types/auth.types';
import { AppConfigService } from '../../config/config.service';
import { AuthService } from './auth.service';
import type {
  AuthRequestContext,
  CsrfTokenResult,
  ForgotPasswordResult,
  LoginResponseBody,
  RegisterResult,
  ResetPasswordResult,
  VerifyEmailResult,
} from './auth.types';
import { ForgotPasswordDto } from './dto/forgot-password.dto';
import { LoginDto } from './dto/login.dto';
import { RegisterDto } from './dto/register.dto';
import { ResetPasswordDto } from './dto/reset-password.dto';
import { VerifyEmailDto } from './dto/verify-email.dto';
import { clearAuthCookies, setAuthCookies, setCsrfCookie } from './services/cookie.helper';

const MAX_IP_LENGTH = 45;
const MAX_USER_AGENT_LENGTH = 512;

function extractRequestContext(req: Request): AuthRequestContext {
  const rawIp = req.ip ?? req.socket?.remoteAddress;
  const rawUserAgent = req.headers['user-agent'];
  return {
    ipAddress: typeof rawIp === 'string' && rawIp.length > 0 ? rawIp.slice(0, MAX_IP_LENGTH) : null,
    userAgent:
      typeof rawUserAgent === 'string' && rawUserAgent.length > 0
        ? rawUserAgent.slice(0, MAX_USER_AGENT_LENGTH)
        : null,
  };
}

function readCookie(req: Request, name: string): string | undefined {
  const cookies: unknown = req.cookies;
  if (typeof cookies !== 'object' || cookies === null) {
    return undefined;
  }
  const value = (cookies as Record<string, unknown>)[name];
  return typeof value === 'string' ? value : undefined;
}

@ApiTags('auth')
@Controller('auth')
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly config: AppConfigService,
  ) {}

  @Public()
  @Get('csrf-token')
  getCsrfToken(@Res({ passthrough: true }) res: Response): CsrfTokenResult {
    const result = this.authService.getCsrfToken();
    setCsrfCookie(res, result.csrfToken, this.config.isProduction);
    return result;
  }

  @Public()
  @SkipCsrf()
  @RateLimit({
    tier: RATE_LIMIT_TIERS.REGISTER.name,
    limit: RATE_LIMIT_TIERS.REGISTER.limit,
    windowSeconds: RATE_LIMIT_TIERS.REGISTER.windowSeconds,
  })
  @Post('register')
  @HttpCode(HttpStatus.CREATED)
  register(@Body() dto: RegisterDto): Promise<RegisterResult> {
    return this.authService.register(dto);
  }

  @Public()
  @SkipCsrf()
  @RateLimit({
    tier: RATE_LIMIT_TIERS.RESEND_VERIFICATION.name,
    limit: RATE_LIMIT_TIERS.RESEND_VERIFICATION.limit,
    ipLimit: RATE_LIMIT_TIERS.RESEND_VERIFICATION.ipLimit,
    windowSeconds: RATE_LIMIT_TIERS.RESEND_VERIFICATION.windowSeconds,
  })
  @Post('resend-verification')
  @HttpCode(HttpStatus.ACCEPTED)
  resendVerification(@Body() dto: ForgotPasswordDto): Promise<ForgotPasswordResult> {
    return this.authService.resendVerification(dto);
  }

  @Public()
  @SkipCsrf()
  @Post('verify-email')
  @HttpCode(HttpStatus.OK)
  verifyEmail(@Body() dto: VerifyEmailDto): Promise<VerifyEmailResult> {
    return this.authService.verifyEmail(dto);
  }

  @Public()
  @SkipCsrf()
  @RateLimit({
    tier: RATE_LIMIT_TIERS.LOGIN.name,
    limit: RATE_LIMIT_TIERS.LOGIN.limit,
    ipLimit: RATE_LIMIT_TIERS.LOGIN.ipLimit,
    windowSeconds: RATE_LIMIT_TIERS.LOGIN.windowSeconds,
  })
  @Post('login')
  @HttpCode(HttpStatus.OK)
  async login(
    @Body() dto: LoginDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<LoginResponseBody> {
    const result = await this.authService.login(dto, extractRequestContext(req));
    setAuthCookies(res, result, this.config.isProduction);
    return {
      user: result.user,
      csrfToken: result.csrfToken,
    };
  }

  @Public()
  @RateLimit({
    tier: RATE_LIMIT_TIERS.REFRESH.name,
    limit: RATE_LIMIT_TIERS.REFRESH.limit,
    windowSeconds: RATE_LIMIT_TIERS.REFRESH.windowSeconds,
  })
  @Post('refresh')
  @HttpCode(HttpStatus.OK)
  async refresh(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<CsrfTokenResult> {
    const rawRefreshToken = readCookie(req, COOKIE_NAMES.REFRESH_TOKEN);
    try {
      const tokens = await this.authService.rotateRefreshToken(rawRefreshToken);
      setAuthCookies(res, tokens, this.config.isProduction);
      return { csrfToken: tokens.csrfToken };
    } catch (error) {
      if (
        error instanceof AppException &&
        (error.code === ERROR_CODES.ERR_TOKEN_REUSE_DETECTED ||
          error.code === ERROR_CODES.ERR_INVALID_REFRESH_TOKEN ||
          error.code === ERROR_CODES.ERR_ACCOUNT_SUSPENDED)
      ) {
        clearAuthCookies(res, this.config.isProduction);
      }
      throw error;
    }
  }

  @Post('logout')
  @HttpCode(HttpStatus.NO_CONTENT)
  async logout(
    @CurrentUser() user: AuthenticatedUser,
    @Res({ passthrough: true }) res: Response,
  ): Promise<void> {
    await this.authService.logout(user);
    clearAuthCookies(res, this.config.isProduction);
  }

  @Post('logout-all')
  @HttpCode(HttpStatus.NO_CONTENT)
  async logoutAll(
    @CurrentUser() user: AuthenticatedUser,
    @Res({ passthrough: true }) res: Response,
  ): Promise<void> {
    await this.authService.logoutAll(user);
    clearAuthCookies(res, this.config.isProduction);
  }

  @Public()
  @SkipCsrf()
  @RateLimit({
    tier: RATE_LIMIT_TIERS.FORGOT_PASSWORD.name,
    limit: RATE_LIMIT_TIERS.FORGOT_PASSWORD.limit,
    ipLimit: RATE_LIMIT_TIERS.FORGOT_PASSWORD.ipLimit,
    windowSeconds: RATE_LIMIT_TIERS.FORGOT_PASSWORD.windowSeconds,
  })
  @Post('forgot-password')
  @HttpCode(HttpStatus.ACCEPTED)
  forgotPassword(@Body() dto: ForgotPasswordDto): Promise<ForgotPasswordResult> {
    return this.authService.forgotPassword(dto);
  }

  @Public()
  @SkipCsrf()
  @Post('reset-password')
  @HttpCode(HttpStatus.OK)
  resetPassword(@Body() dto: ResetPasswordDto): Promise<ResetPasswordResult> {
    return this.authService.resetPassword(dto);
  }
}
