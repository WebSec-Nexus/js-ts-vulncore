// Safe: Strict targetOrigin specified in postMessage
function notifyParent(data) {
  const targetOrigin = 'https://trusted.dashboard.internal';
  window.postMessage(data, targetOrigin);
}
