import { Controller, Get } from '@nestjs/common';
import { ApiTags } from '@nestjs/swagger';
import { Public } from '../../common/decorators/public.decorator';
import type { JwksDocument } from './auth.types';
import { JwtKeyService } from './services/jwt-key.service';

@ApiTags('discovery')
@Controller('.well-known')
export class JwksController {
  constructor(private readonly jwtKeyService: JwtKeyService) {}

  @Public()
  @Get('jwks.json')
  getJwks(): Promise<JwksDocument> {
    return this.jwtKeyService.getPublicJwks();
  }
}
