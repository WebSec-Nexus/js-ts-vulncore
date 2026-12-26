// Safe: Redirection bounded by ALLOWED_REDIRECTS whitelist
const ALLOWED_REDIRECTS = new Set(['/dashboard', '/profile', '/settings']);

function handleLoginRedirect(req, res) {
  const returnTo = req.query.returnUrl || '/dashboard';
  if (ALLOWED_REDIRECTS.has(returnTo)) {
    return res.redirect(returnTo);
  }
  return res.redirect('/dashboard');
}
