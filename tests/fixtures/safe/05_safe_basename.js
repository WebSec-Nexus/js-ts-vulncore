// Safe: path.basename sanitization preventing directory traversal
const fs = require('fs');
const path = require('path');

function loadTemplate(req, res) {
  const safeFilename = path.basename(req.query.file);
  const fullPath = path.join(__dirname, 'templates', safeFilename);
  fs.readFile(fullPath, 'utf8', (err, data) => {
    res.send(data);
  });
}
