import { Global, Module } from '@nestjs/common';
import { MAIL_PROVIDERS } from '../../common/constants/auth.constants';
import { AppConfigService } from '../../config/config.service';
import { InMemoryMailerAdapter } from './in-memory-mailer.adapter';
import { MailerPort } from './mailer.port';
import { MailpitMailerAdapter } from './mailpit-mailer.adapter';
import { ResendMailerAdapter } from './resend-mailer.adapter';

@Global()
@Module({
  providers: [
    {
      provide: MailerPort,
      inject: [AppConfigService],
      useFactory: (config: AppConfigService): MailerPort => {
        switch (config.mailProvider) {
          case MAIL_PROVIDERS.RESEND:
            return new ResendMailerAdapter(config);
          case MAIL_PROVIDERS.MEMORY:
            return new InMemoryMailerAdapter();
          case MAIL_PROVIDERS.MAILPIT:
          default:
            return new MailpitMailerAdapter(config);
        }
      },
    },
  ],
  exports: [MailerPort],
})
export class MailerModule {}
