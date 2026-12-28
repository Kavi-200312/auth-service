import { Injectable, Logger } from '@nestjs/common';
import { Resend } from 'resend';
import type { MailMessage } from '../../common/types/auth.types';
import { AppConfigService } from '../../config/config.service';
import { MailerPort } from './mailer.port';

@Injectable()
export class ResendMailerAdapter extends MailerPort {
  private readonly logger = new Logger(ResendMailerAdapter.name);
  private readonly client: Resend;
  private readonly fromAddress: string;

  constructor(config: AppConfigService) {
    super();
    if (!config.resendApiKey) {
      throw new Error('RESEND_API_KEY is required for ResendMailerAdapter');
    }
    this.fromAddress = config.mailFrom;
    this.client = new Resend(config.resendApiKey);
  }

  async send(message: MailMessage): Promise<void> {
    const result = await this.client.emails.send({
      from: this.fromAddress,
      to: message.to,
      subject: message.subject,
      text: message.text,
      html: message.html,
    });

    if (result.error) {
      this.logger.error(`Resend email delivery failed: ${result.error.message}`);
      throw new Error(`Email delivery failed: ${result.error.message}`);
    }
  }
}
