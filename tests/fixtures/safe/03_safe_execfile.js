// Safe: execFile with separate array arguments without shell interpolation
const { execFile } = require('child_process');

function pingHost(host, cb) {
  const safeHost = String(host).replace(/[^a-zA-Z0-9.-]/g, '');
  execFile('ping', ['-c', '4', safeHost], cb);
}
