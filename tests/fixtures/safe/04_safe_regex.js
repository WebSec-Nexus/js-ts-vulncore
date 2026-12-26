// Safe: Linear bounded regular expression without nested quantifiers
function validateInput(str) {
  const safeRegex = /^[a-zA-Z0-9_-]{1,64}$/;
  return safeRegex.test(str);
}
