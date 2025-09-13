import crypto from 'crypto';

export function generateResetToken(expMinutes = 60) {
  const plainToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(plainToken).digest('hex');
  const expiresAt = new Date(Date.now() + expMinutes * 60 * 1000);
  return { plainToken, tokenHash, expiresAt };
}
export function hashToken(plain) {
  return crypto.createHash('sha256').update(plain).digest('hex');
}
