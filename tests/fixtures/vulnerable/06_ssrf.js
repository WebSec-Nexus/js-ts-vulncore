// Vulnerable: axios request to arbitrary user-supplied URL
const axios = require('axios');

async function fetchWebhook(req, res) {
  const targetUrl = req.body.url;
  const response = await axios.get(targetUrl);
  res.json(response.data);
}
