// Safe: SSRF protection with strict ALLOWED_HOSTS domain whitelist
const axios = require('axios');

const ALLOWED_HOSTS = new Set(['api.internal.service', 'cdn.company.com']);

async function fetchWebhook(targetUrl) {
  const parsed = new URL(targetUrl);
  if (!ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new Error('Host not permitted');
  }
  return axios.get(parsed.toString());
}
