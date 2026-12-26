// Vulnerable: res.redirect with arbitrary user target URL
function handleLoginRedirect(req, res) {
  const returnTo = req.query.returnUrl;
  res.redirect(returnTo);
}
