// Vulnerable: Nested quantifier ReDoS regex
function validateInput(str) {
  const vulnerableRegex = /([a-zA-Z]+)+$/;
  return vulnerableRegex.test(str);
}
