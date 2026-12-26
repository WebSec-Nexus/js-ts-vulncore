// Safe: Cryptographically secure random tokens using crypto.randomBytes
const crypto = require('crypto');

function generateSecureToken() {
  return crypto.randomBytes(32).toString('hex');
}
