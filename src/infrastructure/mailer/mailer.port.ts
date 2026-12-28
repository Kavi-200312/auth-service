import type { MailMessage } from '../../common/types/auth.types';

export abstract class MailerPort {
  abstract send(message: MailMessage): Promise<void>;
}
