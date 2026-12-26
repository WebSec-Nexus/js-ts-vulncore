// Vulnerable: Math.random used to generate password reset tokens
function generateResetToken() {
  const token = Math.random().toString(36).substring(2);
  return token;
}
