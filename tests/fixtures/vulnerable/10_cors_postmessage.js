// Vulnerable: postMessage with wildcard targetOrigin
function sendAuthTokenToParent(token) {
  window.postMessage({ type: 'AUTH', token: token }, '*');
}
