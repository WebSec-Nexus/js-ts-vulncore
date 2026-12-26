// Role: Sample code fixture for custom DSL rule testing

// Insecure: res.cookie without secure: true attribute
function setSessionCookie(res) {
  res.cookie('session', '123', { httpOnly: true });
}

// Safe: res.cookie with secure: true attribute
function setSafeSessionCookie(res) {
  res.cookie('session', '123', { httpOnly: true, secure: true });
}

module.exports = {
  setSessionCookie,
  setSafeSessionCookie
};
