import { Injectable } from '@nestjs/common';
import type { MailMessage } from '../../common/types/auth.types';
import { MailerPort } from './mailer.port';

@Injectable()
export class InMemoryMailerAdapter extends MailerPort {
  private readonly sentMessages: MailMessage[] = [];

  async send(message: MailMessage): Promise<void> {
    this.sentMessages.push(message);
  }

  getSentMessages(): readonly MailMessage[] {
    return this.sentMessages;
  }

  findByRecipient(email: string): readonly MailMessage[] {
    const normalized = email.toLowerCase();
    return this.sentMessages.filter((message) => message.to.toLowerCase() === normalized);
  }

  clear(): void {
    this.sentMessages.length = 0;
  }
}
