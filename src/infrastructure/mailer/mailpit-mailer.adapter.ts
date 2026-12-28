import { Injectable, Logger } from '@nestjs/common';
import nodemailer, { type Transporter } from 'nodemailer';
import type { MailMessage } from '../../common/types/auth.types';
import { AppConfigService } from '../../config/config.service';
import { MailerPort } from './mailer.port';

@Injectable()
export class MailpitMailerAdapter extends MailerPort {
  private readonly logger = new Logger(MailpitMailerAdapter.name);
  private readonly transporter: Transporter;
  private readonly fromAddress: string;

  constructor(config: AppConfigService) {
    super();
    this.fromAddress = config.mailFrom;
    this.transporter = nodemailer.createTransport({
      host: config.smtpHost,
      port: config.smtpPort,
      secure: false,
    });
  }

  async send(message: MailMessage): Promise<void> {
    await this.transporter.sendMail({
      from: this.fromAddress,
      to: message.to,
      subject: message.subject,
      text: message.text,
      html: message.html,
    });
    this.logger.debug(`Email queued via Mailpit to ${message.to}`);
  }
}
