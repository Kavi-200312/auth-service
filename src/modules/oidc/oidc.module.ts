import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module';
import { AuthService } from '../auth/auth.service';
import { OidcTransactionStore } from './oidc-transaction.store';
import { OAUTH_PROVIDERS, OIDC_SESSION_ISSUER } from './oidc.constants';
import { OidcController } from './oidc.controller';
import { OidcRepository } from './oidc.repository';
import { OidcService } from './oidc.service';
import type { OidcSessionIssuer } from './oidc.types';
import type { BaseOAuthProvider } from './providers/base-oauth.provider';
import { GitHubOAuthProvider } from './providers/github-oauth.provider';
import { GoogleOidcProvider } from './providers/google-oidc.provider';
import { OAuthProviderRegistry } from './providers/oauth-provider.registry';

@Module({
  imports: [AuthModule],
  controllers: [OidcController],
  providers: [
    OidcRepository,
    OidcTransactionStore,
    GoogleOidcProvider,
    GitHubOAuthProvider,
    {
      provide: OAUTH_PROVIDERS,
      inject: [GoogleOidcProvider, GitHubOAuthProvider],
      useFactory: (
        google: GoogleOidcProvider,
        github: GitHubOAuthProvider,
      ): readonly BaseOAuthProvider[] => [google, github],
    },
    OAuthProviderRegistry,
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
  exports: [
    OidcService,
    OidcRepository,
    OidcTransactionStore,
    OAuthProviderRegistry,
    GoogleOidcProvider,
    GitHubOAuthProvider,
  ],
})
export class OidcModule {}