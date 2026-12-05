// Real API verification. Requires a tenant API key and a deployed /v1/audit/ingest
// with the pinned checkpoint signing key. Never runs in CI and logs no secrets.
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { createBaselinePolicy, serializePolicy } from '../../build/policy-engine/index.js';
import { appendAudit, readAuditAnchor, readAuditEntries } from '../../build/hook/audit.js';
import { loadTrustStore, verifySignedDocument } from '../../build/hook/trust.js';

const baseUrl = process.env.REINS_API_URL;
const apiKey = process.env.REINS_API_KEY;
if (!baseUrl || !apiKey) {
  console.error('REINS_API_URL and a tenant REINS_API_KEY are required');
  process.exit(2);
}

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'reins-real-api-'));
const home = path.join(root, 'home');
const reinsHome = path.join(home, '.reins');
const project = path.join(root, 'project');
const auditPath = path.join(reinsHome, 'audit', 'wal.jsonl');
fs.mkdirSync(project, { recursive: true });
fs.mkdirSync(path.dirname(auditPath), { recursive: true });
const policyPath = path.join(reinsHome, 'policies.json');
fs.writeFileSync(policyPath, serializePolicy(createBaselinePolicy()));
const environment = {
  homeDir: home,
  reinsHome,
  policyPath,
  policyStatePath: path.join(reinsHome, 'policy-state.json'),
  auditPath,
  cursorPath: path.join(reinsHome, 'audit', 'flush-cursor.json'),
  auditAnchorPath: path.join(reinsHome, 'audit', 'server-anchor.json'),
  localHeadPath: path.join(reinsHome, 'audit', 'local-head.json'),
  workerLockPath: path.join(reinsHome, 'audit', 'flush-worker.lock'),
  installationIdPath: path.join(reinsHome, 'installation-id'),
  protectedStatePaths: [reinsHome],
  platform: process.platform,
  strict: false,
  strictAllowlist: false,
  client: 'claude-code',
  deadlineMs: 1500,
  maxInputBytes: 1024 * 1024,
  flushTimeoutMs: 15000,
  flushAttempts: 3,
  flushBackoffMs: 250,
  auditMaxEntries: 50000,
  auditMaxBytes: 64 * 1024 * 1024,
  eagerFlush: false,
  asyncFlush: false,
  compliance: false,
  cwd: project,
};

for (let seq = 1; seq <= 520; seq++) {
  appendAudit({
    event: 'decision', tool: 'Bash', toolUseId: `real-${seq}`, sessionId: 'real-api',
    agent: 'verification', cwd: project, actionDigest: `sha256:${seq}`,
    decision: 'ALLOW', effect: 'allow', ruleId: 'default.allow', reason: 'real API backlog verification',
  }, environment);
}
const entries = readAuditEntries(auditPath);

// Proxy only to inject a deterministic failure on request 2. Every accepted
// batch is forwarded unchanged to the real staging API with the tenant key.
const requests = [];
const proxy = http.createServer((request, response) => {
  const chunks = [];
  request.on('data', (chunk) => chunks.push(chunk));
  request.on('end', () => {
    const body = Buffer.concat(chunks);
    const payload = JSON.parse(body.toString('utf8'));
    requests.push({ first: payload.entries[0].seq, last: payload.entries.at(-1).seq, timestamps: payload.entries.map((entry) => entry.ts) });
    if (requests.length === 2) {
      response.writeHead(500, { 'content-type': 'text/plain' });
      response.end('injected staging-proxy failure');
      return;
    }
    const target = new URL(baseUrl);
    const transport = target.protocol === 'https:' ? https : http;
    const upstream = transport.request({
      hostname: target.hostname,
      port: target.port || (target.protocol === 'https:' ? 443 : 80),
      path: '/v1/audit/ingest',
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'content-length': body.length,
        authorization: `Bearer ${apiKey}`,
      },
    }, (upstreamResponse) => {
      const upstreamChunks = [];
      upstreamResponse.on('data', (chunk) => upstreamChunks.push(chunk));
      upstreamResponse.on('end', () => {
        response.writeHead(upstreamResponse.statusCode ?? 502, upstreamResponse.headers);
        response.end(Buffer.concat(upstreamChunks));
      });
    });
    upstream.on('error', (error) => {
      response.writeHead(502, { 'content-type': 'text/plain' });
      response.end(error.message);
    });
    upstream.end(body);
  });
});
await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
const proxyUrl = `http://127.0.0.1:${proxy.address().port}`;

function runFlush(url) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [path.resolve('build/bin/reins-hook.js'), 'flush', '--url', url], {
      cwd: project,
      env: { ...process.env, HOME: home, USERPROFILE: home, REINS_HOME: reinsHome },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('close', (exit) => resolve({ exit, stdout, stderr }));
  });
}

const first = await runFlush(proxyUrl);
if (first.exit !== 2) {
  console.error(`expected injected second-batch failure, got ${first.exit}: ${first.stderr}`);
  process.exit(1);
}
const resumed = await runFlush(proxyUrl);
await new Promise((resolve) => proxy.close(resolve));
if (resumed.exit !== 0) {
  console.error(`real resumed flush failed: ${resumed.stderr}`);
  process.exit(1);
}
const drained = await runFlush(baseUrl);

// Idempotent direct replay of the first 100 against the real API.
const duplicate = await fetch(`${baseUrl.replace(/\/$/, '')}/v1/audit/ingest`, {
  method: 'POST',
  headers: { 'content-type': 'application/json', authorization: `Bearer ${apiKey}` },
  body: JSON.stringify({ entries: entries.slice(0, 100) }),
});
const duplicateBody = await duplicate.json();
if (!duplicate.ok || !verifySignedDocument(duplicateBody.checkpoint, loadTrustStore('audit', environment))) {
  console.error(`idempotent replay failed: HTTP ${duplicate.status} ${JSON.stringify(duplicateBody)}`);
  process.exit(1);
}
const invalidUuid = await fetch(`${baseUrl.replace(/\/$/, '')}/v1/audit/ingest`, {
  method: 'POST',
  headers: { 'content-type': 'application/json', authorization: `Bearer ${apiKey}` },
  body: JSON.stringify({ entries: [{ ...entries[0], installationId: 'not-a-uuid' }] }),
});
const invalidUuidBody = await invalidUuid.json();
const conflict = await fetch(`${baseUrl.replace(/\/$/, '')}/v1/audit/ingest`, {
  method: 'POST',
  headers: { 'content-type': 'application/json', authorization: `Bearer ${apiKey}` },
  body: JSON.stringify({ entries: [{ ...entries[0], hash: `sha256:${'0'.repeat(64)}` }] }),
});
const anchor = readAuditAnchor(environment);
const result = {
  entries: entries.length,
  injectedFailure: { exit: first.exit, stderr: first.stderr.replace(/\s+/g, ' ').trim(), cursor: 100 },
  resumed: { exit: resumed.exit, stdout: resumed.stdout.trim() },
  drained: { exit: drained.exit, stdout: drained.stdout.trim() },
  requests: requests.map(({ first, last }) => ({ first, last })),
  orderValid: JSON.stringify(requests.map(({ first, last }) => [first, last])) === JSON.stringify([[1, 100], [101, 200], [101, 200], [201, 300], [301, 400], [401, 500], [501, 520]]),
  timestampsPreserved: false,
  duplicate: { status: duplicate.status, acceptedSeq: duplicateBody.acceptedSeq, checkpointValid: true },
  invalidUuid: { status: invalidUuid.status, body: invalidUuidBody },
  conflictingHash: { status: conflict.status, body: await conflict.json() },
  anchor: anchor ? { seq: anchor.seq, hash: anchor.hash, keyId: anchor.keyId } : null,
  walRetained: readAuditEntries(auditPath).length === 520,
  oldestTimestamp: entries[0].ts,
  newestTimestamp: entries.at(-1).ts,
};
// Compare every proxy batch with the original records by its own first seq.
result.timestampsPreserved = requests.every((request) =>
  request.timestamps.every((timestamp, index) => timestamp === entries[request.first - 1 + index]?.ts)
);
fs.writeFileSync(path.join(root, 'real-api-results.json'), JSON.stringify(result, null, 2));
console.log(JSON.stringify(result, null, 2));
console.log(`RESULTS=${path.join(root, 'real-api-results.json')}`);
if (
  resumed.exit !== 0 ||
  drained.exit !== 0 ||
  conflict.status !== 409 ||
  invalidUuid.status !== 400 ||
  !result.orderValid ||
  !result.timestampsPreserved ||
  anchor?.seq !== 520
) process.exit(1);
