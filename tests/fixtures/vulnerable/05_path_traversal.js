// Vulnerable: readFile with raw user path
const fs = require('fs');

function loadTemplate(req, res) {
  const filePath = req.query.file;
  fs.readFile(filePath, 'utf8', (err, data) => {
    res.send(data);
  });
}
