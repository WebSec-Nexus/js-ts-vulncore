// Vulnerable: node-serialize unserialize on user input
const serialize = require('node-serialize');

function parseCookieSession(req, res) {
  const cookie = req.cookies.profile;
  const session = serialize.unserialize(cookie);
  res.send('Welcome ' + session.username);
}
