// Vulnerable: exec with dynamically interpolated user input
const { exec } = require('child_process');

function pingHost(req, res) {
  const host = req.query.host;
  exec('ping -c 4 ' + host, (err, stdout) => {
    res.send(stdout);
  });
}
