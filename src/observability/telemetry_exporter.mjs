// Role: OpenTelemetry OTLP Distributed Tracing & Prometheus Metrics Exposition Engine
// Flow: Instrument scanner lifecycle -> record OTLP spans & Prometheus metrics -> expose HTTP /metrics & export OTLP JSON
// Boundary: Pure Node.js zero-dependency implementation using native node:crypto, node:http, node:performance
// Invariant: Monotonic timestamps, thread-safe counter/gauge increments, zero NaN metrics, RFC-compliant OTLP JSON

import http from 'node:http';
import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';

/**
 * Generates an OpenTelemetry standard 16-byte hex Trace ID.
 * @returns {string} 32-char lowercase hex string
 */
export function generateTraceId() {
  return crypto.randomBytes(16).toString('hex');
}

/**
 * Generates an OpenTelemetry standard 8-byte hex Span ID.
 * @returns {string} 16-char lowercase hex string
 */
export function generateSpanId() {
  return crypto.randomBytes(8).toString('hex');
}

/**
 * Individual trace span recording timing, hierarchy, attributes, and events.
 */
export class Span {
  /**
   * @param {string} name - Span name (e.g. 'ast_parse', 'taint_analysis')
   * @param {object} [options]
   * @param {string} [options.traceId]
   * @param {string} [options.spanId]
   * @param {string} [options.parentSpanId]
   * @param {object} [options.attributes]
   */
  constructor(name, options = {}) {
    this.name = name;
    this.traceId = options.traceId || generateTraceId();
    this.spanId = options.spanId || generateSpanId();
    this.parentSpanId = options.parentSpanId || null;
    this.startTimeNs = BigInt(Math.floor(performance.timeOrigin * 1e6 + performance.now() * 1e6));
    this.endTimeNs = null;
    this.attributes = { ...(options.attributes || {}) };
    this.events = [];
    this.status = { code: 0, message: 'UNSET' }; // 0: UNSET, 1: OK, 2: ERROR
  }

  setAttribute(key, value) {
    this.attributes[key] = value;
    return this;
  }

  setAttributes(attrs) {
    Object.assign(this.attributes, attrs);
    return this;
  }

  addEvent(name, attributes = {}) {
    this.events.push({
      name,
      timeNs: BigInt(Math.floor(performance.timeOrigin * 1e6 + performance.now() * 1e6)),
      attributes
    });
    return this;
  }

  setStatus(code, message = '') {
    this.status = { code, message };
    return this;
  }

  end() {
    if (this.endTimeNs === null) {
      this.endTimeNs = BigInt(Math.floor(performance.timeOrigin * 1e6 + performance.now() * 1e6));
      if (this.status.code === 0) {
        this.status = { code: 1, message: 'OK' };
      }
    }
    return this;
  }

  get durationMs() {
    if (this.endTimeNs === null) {
      const nowNs = BigInt(Math.floor(performance.timeOrigin * 1e6 + performance.now() * 1e6));
      return Number(nowNs - this.startTimeNs) / 1e6;
    }
    return Number(this.endTimeNs - this.startTimeNs) / 1e6;
  }

  toOtlpJson() {
    return {
      traceId: this.traceId,
      spanId: this.spanId,
      parentSpanId: this.parentSpanId || undefined,
      name: this.name,
      kind: 1, // SPAN_KIND_INTERNAL
      startTimeUnixNano: this.startTimeNs.toString(),
      endTimeUnixNano: (this.endTimeNs || this.startTimeNs).toString(),
      attributes: Object.entries(this.attributes).map(([k, v]) => ({
        key: k,
        value: typeof v === 'number'
          ? (Number.isInteger(v) ? { intValue: v } : { doubleValue: v })
          : typeof v === 'boolean'
            ? { boolValue: v }
            : { stringValue: String(v) }
      })),
      status: {
        code: this.status.code,
        message: this.status.message
      },
      events: this.events.map((e) => ({
        timeUnixNano: e.timeNs.toString(),
        name: e.name,
        attributes: Object.entries(e.attributes).map(([k, v]) => ({
          key: k,
          value: { stringValue: String(v) }
        }))
      }))
    };
  }
}

/**
 * OpenTelemetry Distributed Tracer maintaining active spans and traces.
 */
export class OtelemetryTracer {
  /**
   * @param {object} [options]
   * @param {string} [options.serviceName='js-ts-vulncore']
   * @param {string} [options.serviceVersion='2.3.0']
   */
  constructor(options = {}) {
    this.serviceName = options.serviceName || 'js-ts-vulncore';
    this.serviceVersion = options.serviceVersion || '2.3.0';
    this.spans = [];
    this.activeSpans = new Map();
  }

  startSpan(name, options = {}) {
    const parent = options.parent || null;
    const parentSpanId = parent ? parent.spanId : options.parentSpanId || null;
    const traceId = parent ? parent.traceId : options.traceId || generateTraceId();

    const span = new Span(name, {
      traceId,
      parentSpanId,
      attributes: {
        'service.name': this.serviceName,
        'service.version': this.serviceVersion,
        ...(options.attributes || {})
      }
    });

    this.spans.push(span);
    return span;
  }

  async withSpan(name, fn, options = {}) {
    const span = this.startSpan(name, options);
    try {
      const result = await fn(span);
      span.setStatus(1, 'OK');
      return result;
    } catch (err) {
      span.setStatus(2, err.message);
      span.addEvent('exception', {
        'exception.type': err.name || 'Error',
        'exception.message': err.message,
        'exception.stacktrace': err.stack || ''
      });
      throw err;
    } finally {
      span.end();
    }
  }

  getCompletedSpans() {
    return this.spans.filter((s) => s.endTimeNs !== null);
  }

  clear() {
    this.spans = [];
  }

  toOtlpResourceSpans() {
    const completed = this.getCompletedSpans();
    return {
      resourceSpans: [
        {
          resource: {
            attributes: [
              { key: 'service.name', value: { stringValue: this.serviceName } },
              { key: 'service.version', value: { stringValue: this.serviceVersion } },
              { key: 'telemetry.sdk.language', value: { stringValue: 'nodejs' } },
              { key: 'telemetry.sdk.name', value: { stringValue: 'js-ts-vulncore-otlp' } }
            ]
          },
          scopeSpans: [
            {
              scope: {
                name: 'js-ts-vulncore.tracer',
                version: this.serviceVersion
              },
              spans: completed.map((s) => s.toOtlpJson())
            }
          ]
        }
      ]
    };
  }
}

/**
 * Standard Prometheus Metric Types
 */
export class PrometheusRegistry {
  constructor() {
    this.counters = new Map();
    this.gauges = new Map();
    this.histograms = new Map();
    this.descriptions = new Map();

    this._initDefaultMetrics();
  }

  _initDefaultMetrics() {
    this.registerCounter('vulncore_scans_total', 'Total number of vulnerability scans executed', ['status', 'mode']);
    this.registerCounter('vulncore_files_scanned_total', 'Total number of files evaluated by the engine');
    this.registerCounter('vulncore_findings_total', 'Total security vulnerabilities identified', ['severity', 'rule_id']);
    this.registerGauge('vulncore_cache_entries', 'Current count of cached AST file representations');
    this.registerGauge('vulncore_cache_hit_ratio', 'Calculated ratio of cache hits to total lookups');
    this.registerGauge('vulncore_active_workers', 'Number of parallel worker threads currently processing');
    this.registerHistogram(
      'vulncore_scan_duration_seconds',
      'End-to-end scan duration distribution in seconds',
      [0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]
    );
    this.registerHistogram(
      'vulncore_ast_parse_duration_seconds',
      'AST parsing latency distribution per file in seconds',
      [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5]
    );
  }

  registerCounter(name, help, labelNames = []) {
    this.descriptions.set(name, { type: 'counter', help, labelNames });
    if (!this.counters.has(name)) this.counters.set(name, new Map());
  }

  registerGauge(name, help, labelNames = []) {
    this.descriptions.set(name, { type: 'gauge', help, labelNames });
    if (!this.gauges.has(name)) this.gauges.set(name, new Map());
  }

  registerHistogram(name, help, buckets = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0]) {
    this.descriptions.set(name, {
      type: 'histogram',
      help,
      buckets: [...buckets].sort((a, b) => a - b)
    });
    if (!this.histograms.has(name)) this.histograms.set(name, new Map());
  }

  _formatLabels(labels = {}) {
    const keys = Object.keys(labels).sort();
    if (keys.length === 0) return '';
    const formatted = keys.map((k) => `${k}="${String(labels[k]).replace(/"/g, '\\"')}"`).join(',');
    return `{${formatted}}`;
  }

  incCounter(name, value = 1, labels = {}) {
    if (!this.counters.has(name)) this.registerCounter(name, name);
    const map = this.counters.get(name);
    const key = this._formatLabels(labels);
    const current = map.get(key) || 0;
    map.set(key, current + value);
  }

  setGauge(name, value, labels = {}) {
    if (!this.gauges.has(name)) this.registerGauge(name, name);
    const map = this.gauges.get(name);
    const key = this._formatLabels(labels);
    map.set(key, value);
  }

  observeHistogram(name, value, labels = {}) {
    if (!this.histograms.has(name)) this.registerHistogram(name, name);
    const meta = this.descriptions.get(name);
    const map = this.histograms.get(name);
    const baseKey = this._formatLabels(labels);

    let hist = map.get(baseKey);
    if (!hist) {
      hist = {
        buckets: new Map(meta.buckets.map((b) => [b, 0])),
        count: 0,
        sum: 0
      };
      map.set(baseKey, hist);
    }

    hist.count += 1;
    hist.sum += value;
    for (const b of meta.buckets) {
      if (value <= b) {
        hist.buckets.set(b, hist.buckets.get(b) + 1);
      }
    }
  }

  formatMetrics() {
    const lines = [];

    // Counters
    for (const [name, values] of this.counters.entries()) {
      const meta = this.descriptions.get(name);
      lines.push(`# HELP ${name} ${meta.help}`);
      lines.push(`# TYPE ${name} counter`);
      if (values.size === 0) {
        lines.push(`${name} 0`);
      } else {
        for (const [labels, val] of values.entries()) {
          lines.push(`${name}${labels} ${val}`);
        }
      }
    }

    // Gauges
    for (const [name, values] of this.gauges.entries()) {
      const meta = this.descriptions.get(name);
      lines.push(`# HELP ${name} ${meta.help}`);
      lines.push(`# TYPE ${name} gauge`);
      if (values.size === 0) {
        lines.push(`${name} 0`);
      } else {
        for (const [labels, val] of values.entries()) {
          lines.push(`${name}${labels} ${val}`);
        }
      }
    }

    // Histograms
    for (const [name, values] of this.histograms.entries()) {
      const meta = this.descriptions.get(name);
      lines.push(`# HELP ${name} ${meta.help}`);
      lines.push(`# TYPE ${name} histogram`);
      for (const [labels, hist] of values.entries()) {
        const prefix = labels.length > 0 ? labels.slice(1, -1) + ',' : '';
        for (const [b, count] of hist.buckets.entries()) {
          lines.push(`${name}_bucket{${prefix}le="${b}"} ${count}`);
        }
        lines.push(`${name}_bucket{${prefix}le="+Inf"} ${hist.count}`);
        lines.push(`${name}_sum${labels} ${hist.sum}`);
        lines.push(`${name}_count${labels} ${hist.count}`);
      }
    }

    return lines.join('\n') + '\n';
  }
}

/**
 * Embedded HTTP Prometheus Metrics & OTLP Telemetry Server
 */
export class MetricsExpositionServer {
  /**
   * @param {object} [options]
   * @param {number} [options.port=9090]
   * @param {string} [options.host='127.0.0.1']
   * @param {PrometheusRegistry} [options.registry]
   * @param {OtelemetryTracer} [options.tracer]
   */
  constructor(options = {}) {
    this.port = options.port || 9090;
    this.host = options.host || '127.0.0.1';
    this.registry = options.registry || new PrometheusRegistry();
    this.tracer = options.tracer || new OtelemetryTracer();
    this.server = null;
    this.activeConnections = new Set();
  }

  async start() {
    return new Promise((resolve, reject) => {
      this.server = http.createServer((req, res) => {
        const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
        const pathname = parsedUrl.pathname;

        if (pathname === '/metrics' && req.method === 'GET') {
          const body = this.registry.formatMetrics();
          res.writeHead(200, {
            'Content-Type': 'text/plain; version=0.0.4; charset=utf-8',
            'Content-Length': Buffer.byteLength(body)
          });
          res.end(body);
        } else if (pathname === '/v1/traces' && req.method === 'GET') {
          const otlpPayload = JSON.stringify(this.tracer.toOtlpResourceSpans(), null, 2);
          res.writeHead(200, {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(otlpPayload)
          });
          res.end(otlpPayload);
        } else if (pathname === '/healthz' || pathname === '/health') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ status: 'ok', uptime: process.uptime() }));
        } else {
          res.writeHead(404, { 'Content-Type': 'text/plain' });
          res.end('Not Found');
        }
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
          url: `http://${this.host}:${actualPort}/metrics`,
          tracesUrl: `http://${this.host}:${actualPort}/v1/traces`,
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
