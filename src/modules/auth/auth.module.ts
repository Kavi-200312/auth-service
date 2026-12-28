import { Module } from '@nestjs/common';
import { ACCESS_TOKEN_VERIFIER } from '../../common/guards/jwt-auth.guard';
import { SessionsModule } from '../sessions/sessions.module';
import { AuthController } from './auth.controller';
import { AuthRepository } from './auth.repository';
import { AuthService } from './auth.service';
import { JwksController } from './jwks.controller';
import { JwtKeyService } from './services/jwt-key.service';
import { PasswordService } from './services/password.service';
import { TokenService } from './services/token.service';

@Module({
  imports: [SessionsModule],
  controllers: [AuthController, JwksController],
  providers: [
    AuthRepository,
    AuthService,
    PasswordService,
    JwtKeyService,
    TokenService,
    {
      provide: ACCESS_TOKEN_VERIFIER,
      useExisting: JwtKeyService,
    },
  ],
  exports: [AuthService, JwtKeyService, PasswordService, TokenService, ACCESS_TOKEN_VERIFIER],
})
export class AuthModule {}
