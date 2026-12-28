import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module';
import { AuthService } from '../auth/auth.service';
import { GoogleOidcProvider } from './google-oidc.provider';
import { OidcTransactionStore } from './oidc-transaction.store';
import { OIDC_SESSION_ISSUER } from './oidc.constants';
import { OidcController } from './oidc.controller';
import { OidcRepository } from './oidc.repository';
import { OidcService } from './oidc.service';
import type { OidcSessionIssuer } from './oidc.types';

@Module({
  imports: [AuthModule],
  controllers: [OidcController],
  providers: [
    OidcRepository,
    OidcTransactionStore,
    GoogleOidcProvider,
    OidcService,
    {
      provide: OIDC_SESSION_ISSUER,
      inject: [AuthService],
      useFactory: (authService: AuthService): OidcSessionIssuer => ({
        issueSessionCookies: (userId, ipAddress, userAgent) =>
          authService.createSessionForUser(userId, ipAddress, userAgent),
      }),
    },
  ],
  exports: [OidcService, OidcRepository, OidcTransactionStore, GoogleOidcProvider],
})
export class OidcModule {}
