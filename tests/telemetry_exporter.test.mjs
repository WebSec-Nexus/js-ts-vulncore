import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  generateTraceId,
  generateSpanId,
  Span,
  OtelemetryTracer,
  PrometheusRegistry,
  MetricsExpositionServer
} from '../src/observability/telemetry_exporter.mjs';

describe('OpenTelemetry OTLP Distributed Tracing', () => {
  it('generates compliant 32-char trace IDs and 16-char span IDs', () => {
    const traceId = generateTraceId();
    const spanId = generateSpanId();
    assert.equal(typeof traceId, 'string');
    assert.equal(traceId.length, 32);
    assert.match(traceId, /^[0-9a-f]{32}$/);

    assert.equal(typeof spanId, 'string');
    assert.equal(spanId.length, 16);
    assert.match(spanId, /^[0-9a-f]{16}$/);
  });

  it('records span lifecycle, attributes, events, and status', () => {
    const span = new Span('ast_parse', { traceId: generateTraceId() });
    span.setAttribute('file.path', './src/index.mjs');
    span.setAttribute('file.size_bytes', 4096);
    span.addEvent('tokens_generated', { count: 320 });
    span.end();

    assert.equal(span.name, 'ast_parse');
    assert.equal(span.attributes['file.path'], './src/index.mjs');
    assert.equal(span.attributes['file.size_bytes'], 4096);
    assert.equal(span.events.length, 1);
    assert.equal(span.events[0].name, 'tokens_generated');
    assert.equal(span.status.code, 1);
    assert.equal(span.status.message, 'OK');
    assert.ok(span.durationMs >= 0);

    const otlp = span.toOtlpJson();
    assert.equal(otlp.name, 'ast_parse');
    assert.equal(otlp.status.code, 1);
    assert.ok(Array.isArray(otlp.attributes));
  });

  it('tracer creates child spans, manages withSpan async scoping and handles errors', async () => {
    const tracer = new OtelemetryTracer({ serviceName: 'test-scanner' });

    const result = await tracer.withSpan('root_scan', async (rootSpan) => {
      rootSpan.setAttribute('scan.mode', 'full');

      const child = tracer.startSpan('taint_traversal', { parent: rootSpan });
      child.setAttribute('sources.count', 5);
      child.end();

      return 42;
    });

    assert.equal(result, 42);
    const spans = tracer.getCompletedSpans();
    assert.equal(spans.length, 2);

    const otlpDoc = tracer.toOtlpResourceSpans();
    assert.ok(otlpDoc.resourceSpans);
    assert.equal(otlpDoc.resourceSpans[0].resource.attributes[0].value.stringValue, 'test-scanner');
    assert.equal(otlpDoc.resourceSpans[0].scopeSpans[0].spans.length, 2);

    // Test error handling in withSpan
    await assert.rejects(
      async () => {
        await tracer.withSpan('failing_op', async () => {
          throw new Error('Simulated scan failure');
        });
      },
      /Simulated scan failure/
    );

    const failedSpan = tracer.spans.find((s) => s.name === 'failing_op');
    assert.ok(failedSpan);
    assert.equal(failedSpan.status.code, 2);
    assert.equal(failedSpan.status.message, 'Simulated scan failure');
  });
});

describe('Prometheus Metrics Registry & Exposition Format', () => {
  it('records counters, gauges, and histograms with label formatting', () => {
    const registry = new PrometheusRegistry();

    registry.incCounter('vulncore_scans_total', 1, { status: 'success', mode: 'parallel' });
    registry.incCounter('vulncore_scans_total', 2, { status: 'success', mode: 'parallel' });
    registry.setGauge('vulncore_cache_entries', 150);
    registry.setGauge('vulncore_cache_hit_ratio', 0.88);
    registry.observeHistogram('vulncore_scan_duration_seconds', 0.045);
    registry.observeHistogram('vulncore_scan_duration_seconds', 0.12);

    const formatted = registry.formatMetrics();
    assert.ok(formatted.includes('# HELP vulncore_scans_total'));
    assert.ok(formatted.includes('# TYPE vulncore_scans_total counter'));
    assert.ok(formatted.includes('vulncore_scans_total{mode="parallel",status="success"} 3'));
    assert.ok(formatted.includes('vulncore_cache_entries 150'));
    assert.ok(formatted.includes('vulncore_cache_hit_ratio 0.88'));
    assert.ok(formatted.includes('vulncore_scan_duration_seconds_bucket{le="0.05"} 1'));
    assert.ok(formatted.includes('vulncore_scan_duration_seconds_count 2'));
  });

  it('runs MetricsExpositionServer and serves HTTP /metrics, /v1/traces, and /healthz', async () => {
    const registry = new PrometheusRegistry();
    const tracer = new OtelemetryTracer();
    registry.incCounter('vulncore_files_scanned_total', 42);

    const span = tracer.startSpan('http_check');
    span.end();

    const server = new MetricsExpositionServer({ port: 0, host: '127.0.0.1', registry, tracer });
    const info = await server.start();
    assert.ok(info.port > 0);

    // Fetch /metrics
    const metricsRes = await fetch(info.url);
    assert.equal(metricsRes.status, 200);
    const metricsBody = await metricsRes.text();
    assert.ok(metricsBody.includes('vulncore_files_scanned_total 42'));

    // Fetch /v1/traces
    const tracesRes = await fetch(info.tracesUrl);
    assert.equal(tracesRes.status, 200);
    const tracesJson = await tracesRes.json();
    assert.ok(tracesJson.resourceSpans);

    // Fetch /healthz
    const healthRes = await fetch(`http://127.0.0.1:${info.port}/healthz`);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.status, 'ok');

    await server.stop();
  });
});
