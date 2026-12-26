import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SemanticAstBridge,
  UnifiedSemanticNode
} from '../src/index.mjs';

test('SemanticAstBridge Polyglot Source Parsing', async (t) => {
  const bridge = new SemanticAstBridge();

  await t.test('parses Python FastAPI/Flask routes and execution sinks', () => {
    const pythonCode = `
from fastapi import FastAPI
import subprocess
import sqlite3

app = FastAPI()

@app.get("/api/v1/search")
def search(query: str):
    subprocess.run(["find", query])
    conn = sqlite3.connect("data.db")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM items WHERE name = '{query}'")
    return {"status": "ok"}
    `;

    const nodes = bridge.parseFile('app.py', pythonCode);
    assert.ok(nodes.length >= 3);

    const route = nodes.find(n => n.kind === 'route');
    assert.ok(route);
    assert.equal(route.language, 'python');
    assert.equal(route.name, 'GET /api/v1/search');

    const execSink = nodes.find(n => n.kind === 'sink' && n.metadata.cwe.includes('CWE-78'));
    assert.ok(execSink);

    const dbSink = nodes.find(n => n.kind === 'sink' && n.metadata.cwe.includes('CWE-89'));
    assert.ok(dbSink);
  });

  await t.test('parses Go HTTP routes, os/exec and database/sql sinks', () => {
    const goCode = `
package main

import (
  "net/http"
  "os/exec"
  "database/sql"
)

func setupRoutes(db *sql.DB) {
  http.HandleFunc("/api/export", func(w http.ResponseWriter, r *http.Request) {
    target := r.URL.Query().Get("file")
    cmd := exec.Command("tar", "-czf", target)
    cmd.Run()
    db.Query("SELECT id FROM users WHERE status = 'active'")
  })
}
    `;

    const nodes = bridge.parseFile('main.go', goCode);
    assert.ok(nodes.length >= 3);

    const route = nodes.find(n => n.kind === 'route');
    assert.ok(route);
    assert.equal(route.language, 'go');
    assert.ok(route.name.includes('/api/export'));

    const execSink = nodes.find(n => n.kind === 'sink' && n.metadata.cwe.includes('CWE-78'));
    assert.ok(execSink);

    const dbSink = nodes.find(n => n.kind === 'sink' && n.metadata.cwe.includes('CWE-89'));
    assert.ok(dbSink);
  });

  await t.test('parses Rust Axum routes, Command::new, and FFI extern "C"', () => {
    const rustCode = `
use axum::{routing::get, Router};
use std::process::Command;

#[no_mangle]
pub extern "C" fn native_fast_crypto_hash(input_ptr: *const u8, len: usize) -> u64 {
    Command::new("openssl").arg("version").output().unwrap();
    42
}

pub fn create_router() -> Router {
    Router::new().route("/health", get(|| async { "OK" }))
}
    `;

    const nodes = bridge.parseFile('lib.rs', rustCode);
    assert.ok(nodes.length >= 3);

    const route = nodes.find(n => n.kind === 'route');
    assert.ok(route);
    assert.equal(route.language, 'rust');
    assert.ok(route.name.includes('/health'));

    const execSink = nodes.find(n => n.kind === 'sink');
    assert.ok(execSink);

    const ffiExport = nodes.find(n => n.kind === 'ffi_export');
    assert.ok(ffiExport);
    assert.equal(ffiExport.metadata.functionName, 'native_fast_crypto_hash');
  });
});

test('SemanticAstBridge Cross-Boundary Taint Flow Linking & Topology', async (t) => {
  const bridge = new SemanticAstBridge();

  await t.test('links JavaScript source to Python microservice sink and generates Mermaid diagram', () => {
    const pythonSink = new UnifiedSemanticNode({
      id: 'py-sink-1',
      language: 'python',
      kind: 'sink',
      name: 'subprocess.run',
      filePath: 'services/analytics.py',
      line: 42,
      metadata: { cwe: 'CWE-78' }
    });

    const jsSource = {
      language: 'javascript',
      name: 'req.body.command',
      filePath: 'src/routes/api.js',
      line: 15
    };

    const flow = bridge.linkCrossBoundaryFlow(jsSource, pythonSink, 'http_api');
    assert.equal(flow.flowId, 'flow-1');
    assert.ok(flow.traceDescription.includes('subprocess.run'));

    const mermaid = bridge.toMermaidTopology();
    assert.ok(mermaid.startsWith('graph LR'));
    assert.ok(mermaid.includes('JS_TS_Core'));
    assert.ok(mermaid.includes('PYTHON_Service'));
    assert.ok(mermaid.includes('subprocess.run'));
  });
});
