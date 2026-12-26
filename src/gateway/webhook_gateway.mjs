// Role: Multi-Tenant Git Webhook Ingestion Gateway & Asynchronous Job Dispatcher
// Flow: Receive HTTP webhook -> verify HMAC-SHA256 signature -> enqueue asynchronous scan job -> process via worker queue
// Boundary: Pure ESM zero-dependency implementation; supports GitHub, GitLab, Bitbucket headers
// Invariant: Constant-time signature comparison (crypto.timingSafeEqual), FIFO job queue, zero server crashes on malformed payloads

import http from 'node:http';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';

/**
 * Validates HMAC-SHA256 signatures in constant time.
 * @param {string|Buffer} payload - Raw request body
 * @param {string} secret - Tenant webhook secret
 * @param {string} signature - Header signature (e.g. 'sha256=abc...')
 * @returns {boolean}
 */
export function verifyHmacSha256(payload, secret, signature) {
  if (!payload || !secret || !signature) return false;

  const cleanSig = signature.startsWith('sha256=') ? signature.slice(7) : signature;
  const hmac = crypto.createHmac('sha256', secret);
  hmac.update(payload);
  const expectedDigest = hmac.digest('hex');

  try {
    const expectedBuf = Buffer.from(expectedDigest, 'hex');
    const providedBuf = Buffer.from(cleanSig, 'hex');
    if (expectedBuf.length !== providedBuf.length) return false;
    return crypto.timingSafeEqual(expectedBuf, providedBuf);
  } catch {
    return false;
  }
}

/**
 * Multi-Tenant Git Webhook Ingestion Gateway
 */
export class WebhookGateway extends EventEmitter {
  /**
   * @param {object} [options]
   * @param {number} [options.port=8088]
   * @param {string} [options.host='127.0.0.1']
   * @param {string} [options.defaultSecret]
   * @param {Map<string, string>|object} [options.tenantSecrets] - Map tenantId -> secret
   * @param {number} [options.concurrency=4]
   */
  constructor(options = {}) {
    super();
    this.port = options.port || 8088;
    this.host = options.host || '127.0.0.1';
    this.defaultSecret = options.defaultSecret || null;
    this.tenantSecrets = new Map(
      options.tenantSecrets instanceof Map
        ? options.tenantSecrets
        : Object.entries(options.tenantSecrets || {})
    );
    this.concurrency = Math.max(1, options.concurrency || 4);

    this.server = null;
    this.activeConnections = new Set();
    this.queue = [];
    this.activeWorkers = 0;
    this.jobs = new Map(); // id -> job object
  }

  setTenantSecret(tenantId, secret) {
    this.tenantSecrets.set(tenantId, secret);
  }

  getSecretForTenant(tenantId) {
    return this.tenantSecrets.get(tenantId) || this.defaultSecret;
  }

  /**
   * Enqueues an event for background scanning / processing
   * @param {object} payload
   * @returns {object} job
   */
  enqueueJob(payload) {
    const jobId = `job_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    const job = {
      id: jobId,
      status: 'QUEUED',
      createdAt: new Date().toISOString(),
      startedAt: null,
      completedAt: null,
      event: payload.event || 'unknown',
      provider: payload.provider || 'generic',
      repository: payload.repository || 'unknown',
      ref: payload.ref || null,
      result: null,
      error: null
    };

    this.jobs.set(jobId, job);
    this.queue.push(job);
    this.emit('job:enqueued', job);
    process.nextTick(() => this._drainQueue());
    return job;
  }

  async _drainQueue() {
    if (this.queue.length === 0 || this.activeWorkers >= this.concurrency) return;

    const job = this.queue.shift();
    if (!job) return;

    this.activeWorkers++;
    job.status = 'PROCESSING';
    job.startedAt = new Date().toISOString();
    this.emit('job:started', job);

    try {
      // Allow listeners to perform the actual scan/evaluation via event
      let result = null;
      if (this.listenerCount('job:execute') > 0) {
        result = await new Promise((resolve, reject) => {
          this.emit('job:execute', job, (err, res) => {
            if (err) reject(err);
            else resolve(res);
          });
        });
      } else {
        // Default simulated processing
        result = { processed: true, event: job.event, timestamp: Date.now() };
      }

      job.status = 'COMPLETED';
      job.completedAt = new Date().toISOString();
      job.result = result;
      this.emit('job:completed', job);
    } catch (err) {
      job.status = 'FAILED';
      job.completedAt = new Date().toISOString();
      job.error = err.message || String(err);
      this.emit('job:failed', job, err);
    } finally {
      this.activeWorkers--;
      process.nextTick(() => this._drainQueue());
    }
  }

  /**
   * Starts the HTTP webhook receiver server
   */
  async start() {
    return new Promise((resolve, reject) => {
      this.server = http.createServer(async (req, res) => {
        const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
        const pathname = parsedUrl.pathname;

        // Healthz
        if (pathname === '/healthz' || pathname === '/health') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ status: 'ok', activeWorkers: this.activeWorkers, queueLength: this.queue.length }));
        }

        // Job query endpoint: GET /api/jobs or /api/jobs/:id
        if (pathname === '/api/jobs' && req.method === 'GET') {
          const list = Array.from(this.jobs.values()).slice(-50);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ jobs: list, total: this.jobs.size }));
        }

        if (pathname.startsWith('/api/jobs/') && req.method === 'GET') {
          const jobId = pathname.replace('/api/jobs/', '').trim();
          const job = this.jobs.get(jobId);
          if (!job) {
            res.writeHead(404, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ error: 'Job not found' }));
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ job }));
        }

        // Webhook ingestion: POST /webhook or /webhook/:tenantId
        if (pathname.startsWith('/webhook') && req.method === 'POST') {
          const segments = pathname.split('/').filter(Boolean);
          const tenantId = segments.length > 1 ? segments[1] : 'default';

          const secret = this.getSecretForTenant(tenantId);

          // Read body
          const chunks = [];
          req.on('data', (chunk) => chunks.push(chunk));
          req.on('end', () => {
            const rawBody = Buffer.concat(chunks);

            // Determine provider
            const ghEvent = req.headers['x-github-event'];
            const glEvent = req.headers['x-gitlab-event'];
            const bbEvent = req.headers['x-event-key'];

            let provider = 'generic';
            let event = 'unknown';

            if (ghEvent) {
              provider = 'github';
              event = String(ghEvent);
              const signature = req.headers['x-hub-signature-256'];
              if (secret && !verifyHmacSha256(rawBody, secret, signature)) {
                res.writeHead(401, { 'Content-Type': 'application/json' });
                return res.end(JSON.stringify({ error: 'Invalid HMAC signature' }));
              }
            } else if (glEvent) {
              provider = 'gitlab';
              event = String(glEvent);
              const token = req.headers['x-gitlab-token'];
              if (secret && token !== secret) {
                res.writeHead(401, { 'Content-Type': 'application/json' });
                return res.end(JSON.stringify({ error: 'Invalid GitLab token' }));
              }
            } else if (bbEvent) {
              provider = 'bitbucket';
              event = String(bbEvent);
              const signature = req.headers['x-hub-signature'];
              if (secret && signature && !verifyHmacSha256(rawBody, secret, signature)) {
                res.writeHead(401, { 'Content-Type': 'application/json' });
                return res.end(JSON.stringify({ error: 'Invalid Bitbucket signature' }));
              }
            }

            let parsedJson = {};
            try {
              if (rawBody.length > 0) {
                parsedJson = JSON.parse(rawBody.toString('utf8'));
              }
            } catch {
              res.writeHead(400, { 'Content-Type': 'application/json' });
              return res.end(JSON.stringify({ error: 'Malformed JSON payload' }));
            }

            const repoName =
              parsedJson.repository?.full_name ||
              parsedJson.repository?.name ||
              parsedJson.project?.path_with_namespace ||
              'unknown';

            const job = this.enqueueJob({
              provider,
              event,
              tenantId,
              repository: repoName,
              ref: parsedJson.ref || parsedJson.pull_request?.head?.ref || null,
              rawPayload: parsedJson
            });

            res.writeHead(202, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
              status: 'accepted',
              jobId: job.id,
              provider,
              event,
              tenantId
            }));
          });
          return;
        }

        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not Found');
      });

      this.server.on('connection', (socket) => {
        this.activeConnections.add(socket);
        socket.on('close', () => this.activeConnections.delete(socket));
      });

      this.server.on('error', reject);

      this.server.listen(this.port, this.host, () => {
        const address = this.server.address();
        const actualPort = typeof address === 'object' ? address.port : this.port;
        this.port = actualPort;
        resolve({
          url: `http://${this.host}:${actualPort}/webhook`,
          port: actualPort
        });
      });
    });
  }

  async stop() {
    return new Promise((resolve) => {
      if (!this.server) return resolve();
      for (const socket of this.activeConnections) {
        socket.destroy();
      }
      this.activeConnections.clear();
      this.server.close(() => resolve());
    });
  }
}
