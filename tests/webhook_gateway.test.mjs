import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  verifyHmacSha256,
  WebhookGateway
} from '../src/gateway/webhook_gateway.mjs';

describe('Multi-Tenant Git Webhook Ingestion Gateway', () => {
  it('correctly verifies HMAC-SHA256 signatures in constant time', () => {
    const secret = 'super-secret-key-123';
    const payload = JSON.stringify({ ref: 'refs/heads/main', repository: { name: 'vulncore' } });

    const hmac = crypto.createHmac('sha256', secret);
    hmac.update(payload);
    const validSig = `sha256=${hmac.digest('hex')}`;

    assert.equal(verifyHmacSha256(payload, secret, validSig), true);
    assert.equal(verifyHmacSha256(payload, 'wrong-secret', validSig), false);
    assert.equal(verifyHmacSha256(payload, secret, 'sha256=badbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbad'), false);
    assert.equal(verifyHmacSha256(payload, secret, null), false);
  });

  it('enqueues jobs and transitions lifecycle state via worker queue', async () => {
    const gateway = new WebhookGateway({ concurrency: 2 });

    const job = gateway.enqueueJob({
      provider: 'github',
      event: 'push',
      repository: 'WebSec-Nexus/js-ts-vulncore',
      ref: 'refs/heads/main'
    });

    assert.equal(typeof job.id, 'string');
    assert.ok(['QUEUED', 'PROCESSING', 'COMPLETED'].includes(job.status));

    // Wait for queue drain
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(job.status, 'COMPLETED');
    assert.ok(job.completedAt);
    assert.ok(job.result);
  });

  it('runs HTTP server, authenticates GitHub and GitLab webhooks, and serves job queries', async () => {
    const secret = 'webhook-token-xyz';
    const gateway = new WebhookGateway({ port: 0, defaultSecret: secret });
    const info = await gateway.start();
    const baseUrl = `http://127.0.0.1:${gateway.port}`;

    // 1. Healthz
    const healthRes = await fetch(`${baseUrl}/healthz`);
    assert.equal(healthRes.status, 200);

    // 2. GitHub Push with valid HMAC signature
    const ghPayload = JSON.stringify({
      ref: 'refs/heads/feature',
      repository: { full_name: 'test-org/repo-a' }
    });
    const hmac = crypto.createHmac('sha256', secret).update(ghPayload).digest('hex');

    const ghRes = await fetch(`${baseUrl}/webhook`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'push',
        'X-Hub-Signature-256': `sha256=${hmac}`
      },
      body: ghPayload
    });

    assert.equal(ghRes.status, 202);
    const ghJson = await ghRes.json();
    assert.equal(ghJson.status, 'accepted');
    assert.ok(ghJson.jobId);

    // 3. GitHub Push with invalid signature -> 401
    const badRes = await fetch(`${baseUrl}/webhook`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'push',
        'X-Hub-Signature-256': 'sha256=11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff'
      },
      body: ghPayload
    });
    assert.equal(badRes.status, 401);

    // 4. GitLab Event with token
    const glPayload = JSON.stringify({
      project: { path_with_namespace: 'group/gitlab-repo' }
    });
    const glRes = await fetch(`${baseUrl}/webhook`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Gitlab-Event': 'Push Hook',
        'X-Gitlab-Token': secret
      },
      body: glPayload
    });
    assert.equal(glRes.status, 202);

    // 5. Query Jobs list
    const jobsRes = await fetch(`${baseUrl}/api/jobs`);
    assert.equal(jobsRes.status, 200);
    const jobsJson = await jobsRes.json();
    assert.ok(jobsJson.jobs.length >= 2);

    // 6. Query Job by ID
    const singleJobRes = await fetch(`${baseUrl}/api/jobs/${ghJson.jobId}`);
    assert.equal(singleJobRes.status, 200);
    const singleJobJson = await singleJobRes.json();
    assert.equal(singleJobJson.job.id, ghJson.jobId);

    await gateway.stop();
  });
});
