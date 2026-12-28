import type { MailMessage } from '../../../common/types/auth.types';

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function buildVerificationEmail(
  to: string,
  displayName: string,
  appBaseUrl: string,
  rawToken: string,
): MailMessage {
  const verifyUrl = `${appBaseUrl.replace(/\/$/, '')}/verify-email?token=${encodeURIComponent(rawToken)}`;
  const safeName = escapeHtml(displayName);
  const safeUrl = escapeHtml(verifyUrl);

  return {
    to,
    subject: 'Verify your email address',
    text: `Hello ${displayName},\n\nVerify your email by opening: ${verifyUrl}\n`,
    html: `<p>Hello ${safeName},</p><p>Verify your email by clicking <a href="${safeUrl}">this link</a>.</p>`,
  };
}

export function buildPasswordResetEmail(
  to: string,
  displayName: string,
  appBaseUrl: string,
  rawToken: string,
): MailMessage {
  const resetUrl = `${appBaseUrl.replace(/\/$/, '')}/reset-password?token=${encodeURIComponent(rawToken)}`;
  const safeName = escapeHtml(displayName);
  const safeUrl = escapeHtml(resetUrl);

  return {
    to,
    subject: 'Reset your password',
    text: `Hello ${displayName},\n\nReset your password by opening: ${resetUrl}\n`,
    html: `<p>Hello ${safeName},</p><p>Reset your password by clicking <a href="${safeUrl}">this link</a>.</p>`,
  };
}
