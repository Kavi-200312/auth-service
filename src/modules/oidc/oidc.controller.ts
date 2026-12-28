import {
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Query,
  Req,
  Res,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import {
  COOKIE_NAMES,
  COOKIE_PATHS,
  RATE_LIMIT_TIERS,
} from '../../common/constants/auth.constants';
import { CurrentUser } from '../../common/decorators/current-user.decorator';
import { Public } from '../../common/decorators/public.decorator';
import { RateLimit } from '../../common/decorators/rate-limit.decorator';
import type { AuthenticatedUser } from '../../common/types/auth.types';
import { AppConfigService } from '../../config/config.service';
import { setAuthCookies } from '../auth/services/cookie.helper';
import { OIDC_TXN_COOKIE_MAX_AGE_MS } from './oidc.constants';
import { OidcProviderParamDto } from './oidc.dto';
import { OidcService } from './oidc.service';
import type { OidcLinkedAccountView } from './oidc.types';

@Controller('auth/oidc')
export class OidcController {
  constructor(
    private readonly oidcService: OidcService,
    private readonly config: AppConfigService,
  ) {}

  @Public()
  @RateLimit({
    tier: RATE_LIMIT_TIERS.OIDC.name,
    limit: RATE_LIMIT_TIERS.OIDC.limit,
    windowSeconds: RATE_LIMIT_TIERS.OIDC.windowSeconds,
  })
  @Get('google')
  async startGoogle(@Res() res: Response): Promise<void> {
    const { authorizationUrl, txnToken } = await this.oidcService.startGoogleFlow();

    res.cookie(COOKIE_NAMES.OIDC_TXN, txnToken, {
      httpOnly: true,
      secure: this.config.isProduction,
      sameSite: 'lax',
      path: COOKIE_PATHS.OIDC,
      maxAge: OIDC_TXN_COOKIE_MAX_AGE_MS,
    });
    res.redirect(HttpStatus.FOUND, authorizationUrl);
  }

  @Public()
  @RateLimit({
    tier: RATE_LIMIT_TIERS.OIDC.name,
    limit: RATE_LIMIT_TIERS.OIDC.limit,
    windowSeconds: RATE_LIMIT_TIERS.OIDC.windowSeconds,
  })
  @Get('google/callback')
  async handleGoogleCallback(
    @Query() query: Record<string, unknown>,
    @Req() req: Request,
    @Res() res: Response,
  ): Promise<void> {
    const cookies = req.cookies as Record<string, unknown> | undefined;
    const rawTxn = cookies?.[COOKIE_NAMES.OIDC_TXN];
    const txnCookie = typeof rawTxn === 'string' ? rawTxn : undefined;
    const rawUserAgent = req.headers['user-agent'];

    try {
      const result = await this.oidcService.handleGoogleCallback({
        code: query['code'],
        state: query['state'],
        txnCookie,
        ipAddress: req.ip ?? null,
        userAgent: typeof rawUserAgent === 'string' ? rawUserAgent : null,
      });

      // Clear oidc_txn before res.redirect() flushes response headers.
      this.clearTxnCookie(res);
      setAuthCookies(res, result.session, this.config.isProduction);
      res.redirect(HttpStatus.FOUND, result.redirectUrl);
    } catch (error) {
      this.clearTxnCookie(res);
      throw error;
    }
  }

  @Get('accounts')
  async listAccounts(
    @CurrentUser() user: AuthenticatedUser,
  ): Promise<readonly OidcLinkedAccountView[]> {
    return this.oidcService.listLinkedAccounts(user.id);
  }

  @Delete('accounts/:provider')
  @HttpCode(HttpStatus.NO_CONTENT)
  async unlinkAccount(
    @CurrentUser() user: AuthenticatedUser,
    @Param() params: OidcProviderParamDto,
  ): Promise<void> {
    await this.oidcService.unlinkProvider(user.id, params.provider);
  }

  private clearTxnCookie(res: Response): void {
    res.clearCookie(COOKIE_NAMES.OIDC_TXN, {
      httpOnly: true,
      secure: this.config.isProduction,
      sameSite: 'lax',
      path: COOKIE_PATHS.OIDC,
    });
  }
}
