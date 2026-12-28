import { Module } from '@nestjs/common';
import { GoogleOidcProvider } from './google-oidc.provider';
import { OidcTransactionStore } from './oidc-transaction.store';
import { OidcController } from './oidc.controller';
import { OidcRepository } from './oidc.repository';
import { OidcService } from './oidc.service';

@Module({
  controllers: [OidcController],
  providers: [OidcRepository, OidcTransactionStore, GoogleOidcProvider, OidcService],
  exports: [OidcService, OidcRepository, OidcTransactionStore, GoogleOidcProvider],
})
export class OidcModule {}
