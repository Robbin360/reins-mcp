import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import test from 'node:test';
import {
  canonicalJson,
  createBaselinePolicy,
  serializePolicy,
  signPolicyV2,
} from '../../build/policy-engine/index.js';
import { appendAudit, readLocalHead, withFinalEffects } from '../../build/hook/audit.js';
import { startAsyncFlush } from '../../build/hook/delivery.js';

const HOOK = path.resolve('build/bin/reins-hook.js');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'reins-p02-integration-'));
  const home = path.join(root, 'home');
  const project = path.join(root, 'project');
  const reinsHome = path.join(home, '.reins');
  const policyPath = path.join(reinsHome, 'policies.json');
  const policyStatePath = path.join(reinsHome, 'policy-state.json');
  const auditPath = path.join(reinsHome, 'audit', 'wal.jsonl');
  const anchorPath = path.join(reinsHome, 'audit', 'server-anchor.json');
  const localHeadPath = path.join(reinsHome, 'audit', 'local-head.json');
  const cursorPath = path.join(reinsHome, 'audit', 'flush-cursor.json');
  const workerLockPath = path.join(reinsHome, 'audit', 'flush-worker.lock');
  const auditConflictPath = path.join(reinsHome, 'audit', 'delivery-conflict.json');
  const installationIdPath = path.join(reinsHome, 'installation-id');
  fs.mkdirSync(project, { recursive: true });
  fs.mkdirSync(path.dirname(auditPath), { recursive: true });
  const policyKeys = generateKeyPairSync('ed25519');
  const auditKeys = generateKeyPairSync('ed25519');
  const policyTrustPath = path.join(root, 'policy-trust.json');
  const auditTrustPath = path.join(root, 'audit-trust.json');
  fs.writeFileSync(policyTrustPath, JSON.stringify({ keys: [publicEntry('integration-policy', policyKeys.publicKey)] }));
  fs.writeFileSync(auditTrustPath, JSON.stringify({ keys: [publicEntry('integration-audit', auditKeys.publicKey)] }));
  const policy = createBaselinePolicy({ version: 'p02-v1' });
  fs.writeFileSync(policyPath, serializePolicy(policy));
  const env = { ...process.env };
  for (const key of Object.keys(env)) if (key.startsWith('REINS_')) delete env[key];
  Object.assign(env, {
    HOME: home, USERPROFILE: home, REINS_HOME: reinsHome,
    REINS_POLICY_TRUST_PATH: policyTrustPath, REINS_AUDIT_TRUST_PATH: auditTrustPath,
  });
  t.after(async () => {
    // Detached flush workers may still hold the project cwd briefly on Windows.
    for (let attempt = 0; attempt < 30; attempt++) {
      try {
        fs.rmSync(root, { recursive: true, force: true });
        return;
      } catch (error) {
        if (!['EBUSY', 'EPERM'].includes(error?.code) || attempt === 29) throw error;
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
    }
  });
  return {
    root, home, project, reinsHome, policyPath, policyStatePath, auditPath, anchorPath,
    localHeadPath, cursorPath, workerLockPath, auditConflictPath, installationIdPath, policy, policyKeys, auditKeys, env,
  };
}

function publicEntry(keyId, publicKey) {
  return { keyId, publicKey: publicKey.export({ format: 'der', type: 'spki' }).toString('base64') };
}

function run(f, args, input = '', extraEnv = {}) {
  return new Promise((resolve) => {
    const started = performance.now();
    const child = spawn(process.execPath, [HOOK, ...args], {
      cwd: f.project, env: { ...f.env, ...extraEnv }, stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => child.kill(), 20000);
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('close', (exit) => {
      clearTimeout(timer);
      resolve({ exit, stdout, stderr, ms: Math.round((performance.now() - started) * 100) / 100 });
    });
    child.stdin.end(input);
  });
}

function pre(f, command = 'npm test', options = {}) {
  return run(f, ['pre', '--client', options.client ?? 'claude-code'], JSON.stringify({
    tool_name: 'Bash', tool_input: { command }, cwd: options.cwd ?? f.project,
    session_id: 'p02', tool_use_id: options.id ?? `p02-${Math.random()}`,
    hook_event_name: 'PreToolUse',
  }), options.env ?? {});
}

function rule(result) {
  return result.stderr.match(/Rule:\s+([^\s]+)/)?.[1] ?? null;
}

function audits(f) {
  if (!fs.existsSync(f.auditPath)) return [];
  return fs.readFileSync(f.auditPath, 'utf8').split(/\r?\n/).filter(Boolean).map(JSON.parse);
}

function signedPolicy(f, sequence) {
  const now = Date.now();
  return signPolicyV2({
    schema: 'reins.policy.v2', policyId: 'p02-policy', tenantId: 'local', sequence,
    version: `signed-${sequence}`, issuedAt: new Date(now - 3600000).toISOString(),
    notBefore: new Date(now - 3600000).toISOString(), expiresAt: new Date(now + 23 * 3600000).toISOString(),
    keyId: 'integration-policy', defaultEffect: 'allow',
    workspace: { writeOutside: 'deny', protectedPaths: [] }, rules: [],
  }, f.policyKeys.privateKey);
}

function checkpoint(f, entry) {
  const body = {
    schema: 'reins.audit-checkpoint.v1', installationId: entry.installationId,
    seq: entry.seq, hash: entry.hash, issuedAt: new Date().toISOString(), keyId: 'integration-audit',
  };
  return { ...body, signature: sign(null, Buffer.from(canonicalJson(body)), f.auditKeys.privateKey).toString('base64') };
}

async function server(f, handler) {
  const instance = http.createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => { body += chunk; });
    request.on('end', () => handler(JSON.parse(body), response, f));
  });
  await new Promise((resolve) => instance.listen(0, '127.0.0.1', resolve));
  return {
    url: `http://127.0.0.1:${instance.address().port}`,
    close: () => new Promise((resolve) => instance.close(resolve)),
  };
}

async function unusedPort() {
  const srv = await server({ }, (_payload, response) => response.end());
  const port = Number(new URL(srv.url).port);
  await srv.close();
  return port;
}

async function waitFor(predicate, timeoutMs = 12000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = predicate();
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  return null;
}

function appendEnvironment(f) {
  return {
    homeDir: f.home, reinsHome: f.reinsHome, policyPath: f.policyPath, policyStatePath: f.policyStatePath,
    auditPath: f.auditPath, cursorPath: f.cursorPath, auditAnchorPath: f.anchorPath,
    localHeadPath: f.localHeadPath, workerLockPath: f.workerLockPath,
    installationIdPath: f.installationIdPath, protectedStatePaths: [f.reinsHome],
    platform: process.platform, strict: false, strictAllowlist: false, client: 'claude-code',
    deadlineMs: 1500, maxInputBytes: 1024 * 1024, flushTimeoutMs: 1000,
    flushAttempts: 2, flushBackoffMs: 10, auditMaxEntries: 50000, auditMaxBytes: 64 * 1024 * 1024,
    eagerFlush: false, asyncFlush: false, compliance: false, cwd: f.project,
  };
}

function appendMany(f, count, start = 1, onDuration) {
  const environment = appendEnvironment(f);
  for (let index = start; index < start + count; index++) {
    const started = performance.now();
    appendAudit({
      event: 'decision', tool: 'Bash', toolUseId: `bulk-${index}`, sessionId: 'bulk',
      agent: 'test', cwd: f.project, actionDigest: `sha256:${index}`,
      decision: 'ALLOW', effect: 'allow', ruleId: 'default.allow', reason: 'bulk',
    }, environment);
    if (onDuration) onDuration(performance.now() - started, index);
  }
}

test('install prepares an empty WAL and genesis HWM idempotently', async (t) => {
  const f = fixture(t);
  const settingsPath = path.join(f.project, '.claude', 'settings.json');
  const installed = await run(f, ['install', '--settings', settingsPath]);
  assert.equal(installed.exit, 0, installed.stderr);
  assert.equal(fs.statSync(f.auditPath).size, 0);
  const head = readLocalHead(appendEnvironment(f));
  assert.equal(head.seq, 0);
  assert.equal(head.hash, 'GENESIS');
  const first = await pre(f);
  assert.equal(first.exit, 0, first.stderr);
  const before = fs.readFileSync(f.auditPath);
  const second = await run(f, ['install', '--settings', settingsPath]);
  assert.equal(second.exit, 0, second.stderr);
  assert.deepEqual(fs.readFileSync(f.auditPath), before);
});

test('async starts one worker for backlog, not a new Node process per action', async (t) => {
  const f = fixture(t);
  appendMany(f, 1);
  const srv = await server(f, (payload, response, fixture) => {
    const entry = payload.entries.at(-1);
    setTimeout(() => {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ acceptedSeq: entry.seq, checkpoint: checkpoint(fixture, entry) }));
    }, 200);
  });
  const previousEnv = { ...process.env };
  Object.assign(process.env, f.env);
  try {
    const environment = { ...appendEnvironment(f), asyncFlush: true, apiUrl: srv.url };
    assert.equal(startAsyncFlush(environment), 'started');
    assert.equal(startAsyncFlush(environment), 'active');
    await waitFor(() => !fs.existsSync(f.workerLockPath));
    assert.equal(startAsyncFlush(environment), 'idle');
  } finally {
    process.env = previousEnv;
    await srv.close();
  }
});

test('async delivery does not deny or wait for a dead server; WAL retains finalEffect ALLOW', async (t) => {
  const f = fixture(t);
  const port = await unusedPort();
  const result = await pre(f, 'npm test', {
    env: { REINS_API_URL: `http://127.0.0.1:${port}`, REINS_FLUSH_TIMEOUT_MS: '100', REINS_FLUSH_BACKOFF_MS: '20', REINS_FLUSH_ATTEMPTS: '2' },
  });
  assert.equal(result.exit, 0, result.stderr);
  assert.ok(result.ms < 5000, `async decision waited ${result.ms}ms`);
  const failure = await waitFor(() => audits(f).find((entry) => entry.ruleId === 'audit.delivery-failed'));
  assert.ok(failure, 'async worker did not record delivery failure');
  assert.equal(audits(f)[0].decision, 'ALLOW');
  assert.equal(withFinalEffects(audits(f))[0].finalEffect, 'allow');
  assert.match(failure.reason, /remains buffered|next retry/);
  await waitFor(() => !fs.existsSync(f.workerLockPath));
});

test('eager compliance denies on delivery failure and aggregates finalEffect DENY', async (t) => {
  const f = fixture(t);
  const port = await unusedPort();
  const result = await pre(f, 'npm test', {
    env: { REINS_API_URL: `http://127.0.0.1:${port}`, REINS_EAGER_FLUSH: '1', REINS_COMPLIANCE: '1', REINS_FLUSH_TIMEOUT_MS: '100' },
  });
  assert.equal(result.exit, 2);
  assert.equal(rule(result), 'audit.eager-flush-failed');
  const entries = withFinalEffects(audits(f));
  assert.equal(entries[0].effect, 'allow');
  assert.equal(entries[0].finalEffect, 'deny');
  assert.equal(entries.at(-1).finalEffect, 'deny');
});

test('production requires the first checkpoint, then permits valid actions', async (t) => {
  const f = fixture(t);
  fs.writeFileSync(f.policyPath, serializePolicy(signedPolicy(f, 1)));
  const srv = await server(f, (payload, response, fixture) => {
    const entry = payload.entries.at(-1);
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end(JSON.stringify({ acceptedSeq: entry.seq, checkpoint: checkpoint(fixture, entry) }));
  });
  try {
    const productionEnv = {
      REINS_ENV: 'test', REINS_REQUIRE_POLICY: '1', REINS_API_URL: srv.url,
      REINS_FLUSH_TIMEOUT_MS: '1000', REINS_FLUSH_BACKOFF_MS: '10',
    };
    const first = await pre(f, 'npm test', { env: productionEnv });
    assert.equal(first.exit, 2, first.stderr);
    assert.equal(rule(first), 'audit.anchor-required', first.stderr);
    await waitFor(() => fs.existsSync(f.anchorPath));
    assert.ok(fs.existsSync(f.anchorPath), 'background worker did not establish first anchor');
    const second = await pre(f, 'npm test', { env: productionEnv });
    assert.equal(second.exit, 0, second.stderr);
    await waitFor(() =>
      !fs.existsSync(f.workerLockPath) &&
      fs.existsSync(f.cursorPath) &&
      JSON.parse(fs.readFileSync(f.cursorPath, 'utf8')).lastSeq >= 2
    );
  } finally {
    await srv.close();
  }
});

test('production without any API denies anchor-required instead of failing open', async (t) => {
  const f = fixture(t);
  fs.writeFileSync(f.policyPath, serializePolicy(signedPolicy(f, 1)));
  const result = await pre(f, 'npm test', { env: { REINS_ENV: 'test', REINS_REQUIRE_POLICY: '1' } });
  assert.equal(result.exit, 2);
  assert.equal(rule(result), 'audit.anchor-required', result.stderr);
});

test('HWM detects truncation and a missing high-water mark before the first checkpoint', async (t) => {
  const f = fixture(t);
  appendMany(f, 3);
  fs.truncateSync(f.auditPath, 0);
  const truncated = await run(f, ['audit', 'verify']);
  assert.equal(truncated.exit, 2);
  assert.match(truncated.stderr, /local high-water mark|local-head/);
  const denied = await pre(f);
  assert.equal(denied.exit, 2);
  assert.equal(rule(denied), 'audit.write-failed');

  const f2 = fixture(t);
  appendMany(f2, 2);
  fs.rmSync(f2.localHeadPath);
  const missing = await run(f2, ['audit', 'verify']);
  assert.equal(missing.exit, 2);
  assert.match(missing.stderr, /local-head-missing/);
  const deniedMissing = await pre(f2);
  assert.equal(deniedMissing.exit, 2);
});

test('entry and byte caps deny audit.buffer-full without deleting pending entries', async (t) => {
  const f = fixture(t);
  const env = { REINS_AUDIT_MAX_ENTRIES: '3' };
  for (let index = 0; index < 3; index++) assert.equal((await pre(f, 'npm test', { env })).exit, 0);
  const full = await pre(f, 'npm test', { env });
  assert.equal(full.exit, 2);
  assert.equal(rule(full), 'audit.buffer-full');
  assert.equal(audits(f).length, 3);

  const f2 = fixture(t);
  const first = await pre(f2, 'npm test', { env: { REINS_AUDIT_MAX_BYTES: '1200' } });
  assert.equal(first.exit, 0, first.stderr);
  const second = await pre(f2, 'npm test', { env: { REINS_AUDIT_MAX_BYTES: '1200' } });
  assert.equal(second.exit, 2);
  assert.equal(rule(second), 'audit.buffer-full');
  assert.equal(audits(f2).length, 1);
});

test('append remains O(1) at 6 and 5000 entries', async (t) => {
  const f = fixture(t);
  appendMany(f, 2);
  const small = [];
  appendMany(f, 6, 3, (duration) => small.push(duration));
  const large = [];
  appendMany(f, 4992, 9, (duration, index) => {
    if (index > 4900) large.push(duration);
  });
  const percentile = (values, p) => [...values].sort((a, b) => a - b)[Math.ceil(values.length * p / 100) - 1];
  const smallP50 = Math.round(percentile(small, 50) * 100) / 100;
  const largeP50 = Math.round(percentile(large, 50) * 100) / 100;
  const metrics = { entries: audits(f).length, smallSample: small.length, largeSample: large.length, smallP50, largeP50 };
  console.log(`P02_O1_METRICS=${JSON.stringify(metrics)}`);
  assert.equal(metrics.entries, 5000);
  assert.equal(readLocalHead(appendEnvironment(f)).seq, 5000);
  assert.ok(largeP50 <= smallP50 * 6 + 50, `append grew with WAL size: ${JSON.stringify(metrics)}`);
  const verify = await run(f, ['audit', 'verify']);
  assert.equal(verify.exit, 0, verify.stderr);
});

test('409 is non-retryable: background delivery halts visibly and does not advance the cursor', async (t) => {
  const f = fixture(t);
  appendMany(f, 2);
  let requests = 0;
  const srv = await server(f, (_payload, response) => {
    requests++;
    response.writeHead(409, { 'content-type': 'application/json' });
    response.end(JSON.stringify({ error: 'installationId+seq already exists with a different hash', acceptedSeq: 0 }));
  });
  try {
    const first = await run(f, ['flush', '--background', '--url', srv.url]);
    assert.equal(first.exit, 2);
    assert.match(first.stderr, /conflict|manual resolution/);
    assert.equal(requests, 1);
    assert.ok(fs.existsSync(f.auditConflictPath), `first=${JSON.stringify(first)} audits=${JSON.stringify(audits(f).map((entry) => entry.ruleId))}`);
    assert.equal(audits(f).at(-1).ruleId, 'audit.delivery-conflict');

    const second = await run(f, ['flush', '--background', '--url', srv.url]);
    assert.equal(second.exit, 0);
    assert.equal(requests, 1, 'conflict marker must stop new workers');
    assert.equal(fs.existsSync(f.cursorPath), false, 'cursor must not advance on conflict');
  } finally {
    await srv.close();
  }
});

test('520-entry backlog resumes in order and preserves historical timestamps', async (t) => {
  const f = fixture(t);
  appendMany(f, 520);
  const requests = [];
  let requestsSeen = 0;
  const srv = await server(f, (payload, response, fixture) => {
    requestsSeen++;
    requests.push({ first: payload.entries[0].seq, last: payload.entries.at(-1).seq, timestamps: payload.entries.map((entry) => entry.ts) });
    if (requestsSeen === 2) {
      response.writeHead(500);
      response.end('injected failure');
      return;
    }
    const entry = payload.entries.at(-1);
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end(JSON.stringify({ acceptedSeq: entry.seq, checkpoint: checkpoint(fixture, entry) }));
  });
  try {
    const first = await run(f, ['flush', '--url', srv.url]);
    assert.equal(first.exit, 2);
    assert.equal(JSON.parse(fs.readFileSync(f.cursorPath, 'utf8')).lastSeq, 100);
    const resumed = await run(f, ['flush', '--url', srv.url]);
    assert.equal(resumed.exit, 0, resumed.stderr);
    assert.equal(JSON.parse(fs.readFileSync(f.cursorPath, 'utf8')).lastSeq, 520);
    assert.deepEqual(requests.map((request) => [request.first, request.last]), [
      [1, 100], [101, 200], [101, 200], [201, 300], [301, 400], [401, 500], [501, 520],
    ]);
    assert.equal(audits(f).length, 520);
    assert.equal((await run(f, ['audit', 'verify'])).exit, 0);
    const wal = audits(f);
    for (const request of requests) {
      assert.deepEqual([...request.timestamps].sort(), request.timestamps);
      request.timestamps.forEach((timestamp, index) => {
        assert.equal(timestamp, wal[request.first - 1 + index].ts);
      });
    }
  } finally {
    await srv.close();
  }
});
