import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  canonicalJson,
  createBaselinePolicy,
  evaluateAction,
  finalizePolicy,
  serializePolicy,
  signPolicyV2,
  TrustStore,
  validatePolicy,
} from '../../build/policy-engine/index.js';

const HOOK = path.resolve('build/bin/reins-hook.js');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'reins-security-integration-'));
  const home = path.join(root, 'home');
  const project = path.join(root, 'project');
  const reinsHome = path.join(home, 'reins-state-long');
  const policyPath = path.join(reinsHome, 'policies.json');
  const policyStatePath = path.join(reinsHome, 'policy-state.json');
  const auditPath = path.join(reinsHome, 'audit', 'wal.jsonl');
  const anchorPath = path.join(reinsHome, 'audit', 'server-anchor.json');
  const cursorPath = path.join(reinsHome, 'audit', 'flush-cursor.json');
  fs.mkdirSync(project, { recursive: true });
  fs.mkdirSync(path.dirname(auditPath), { recursive: true });
  const policyKeys = generateKeyPairSync('ed25519');
  const auditKeys = generateKeyPairSync('ed25519');
  const policyTrustPath = path.join(root, 'policy-trust.json');
  const auditTrustPath = path.join(root, 'audit-trust.json');
  fs.writeFileSync(policyTrustPath, JSON.stringify({ keys: [publicEntry('integration-policy', policyKeys.publicKey)] }));
  fs.writeFileSync(auditTrustPath, JSON.stringify({ keys: [publicEntry('integration-audit', auditKeys.publicKey)] }));
  const policy = createBaselinePolicy({ version: 'integration-v1' });
  fs.writeFileSync(policyPath, serializePolicy(policy));
  const env = { ...process.env };
  for (const key of Object.keys(env)) if (key.startsWith('REINS_')) delete env[key];
  Object.assign(env, {
    HOME: home,
    USERPROFILE: home,
    REINS_HOME: reinsHome,
    REINS_POLICY_TRUST_PATH: policyTrustPath,
    REINS_AUDIT_TRUST_PATH: auditTrustPath,
  });
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return {
    root, home, project, reinsHome, policyPath, policyStatePath, auditPath, anchorPath, cursorPath,
    policy, policyKeys, auditKeys, policyTrustPath, auditTrustPath, env,
  };
}

function publicEntry(keyId, publicKey) {
  return { keyId, publicKey: publicKey.export({ format: 'der', type: 'spki' }).toString('base64') };
}

function run(f, args, input = '', extraEnv = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [HOOK, ...args], {
      cwd: f.project,
      env: { ...f.env, ...extraEnv },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => child.kill(), 20000);
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ exit: code, stdout, stderr });
    });
    child.stdin.end(input);
  });
}

function pre(f, toolName, toolInput, options = {}) {
  const id = options.id ?? `test-${Math.random().toString(36).slice(2)}`;
  return run(f, ['pre', '--client', options.client ?? 'claude-code'], JSON.stringify({
    tool_name: toolName,
    tool_input: toolInput,
    cwd: options.cwd ?? f.project,
    session_id: options.sessionId ?? 'security-integration',
    tool_use_id: id,
    hook_event_name: 'PreToolUse',
  }), options.env ?? {});
}

function post(f, toolName, toolInput, response, options = {}) {
  return run(f, ['post', '--client', 'claude-code'], JSON.stringify({
    tool_name: toolName,
    tool_input: toolInput,
    cwd: options.cwd ?? f.project,
    session_id: options.sessionId ?? 'security-integration',
    tool_use_id: options.id,
    hook_event_name: 'PostToolUse',
    tool_response: response,
  }), options.env ?? {});
}

function rule(result) {
  return result.stderr.match(/Rule:\s+([^\s]+)/)?.[1] ??
    result.stdout.match(/permissionDecisionReason[^\(]*\(([^\)]+)\)/)?.[1] ?? null;
}

function audits(f) {
  if (!fs.existsSync(f.auditPath)) return [];
  return fs.readFileSync(f.auditPath, 'utf8').split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line));
}

function signedPolicy(f, sequence, overrides = {}) {
  const now = Date.now();
  return signPolicyV2({
    schema: 'reins.policy.v2',
    policyId: 'integration-policy',
    tenantId: 'integration-tenant',
    sequence,
    version: `signed-${sequence}`,
    issuedAt: new Date(now - 60 * 60 * 1000).toISOString(),
    notBefore: new Date(now - 2 * 60 * 60 * 1000).toISOString(),
    expiresAt: new Date(now + 23 * 60 * 60 * 1000).toISOString(),
    keyId: 'integration-policy',
    defaultEffect: 'allow',
    workspace: { writeOutside: 'deny', protectedPaths: [] },
    rules: [],
    ...overrides,
  }, f.policyKeys.privateKey);
}

async function checkpointServer(f, handler) {
  const server = http.createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => { body += chunk; });
    request.on('end', () => {
      const payload = JSON.parse(body);
      handler(payload, response, f);
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  return {
    url: `http://127.0.0.1:${address.port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

function signedCheckpoint(f, entry, keyId = 'integration-audit') {
  const body = {
    schema: 'reins.audit-checkpoint.v1',
    installationId: entry.installationId,
    seq: entry.seq,
    hash: entry.hash,
    issuedAt: new Date().toISOString(),
    keyId,
  };
  return { ...body, signature: sign(null, Buffer.from(canonicalJson(body)), f.auditKeys.privateKey).toString('base64') };
}

test('ASK stays ASK for claude-code and becomes DENY for generic clients', async (t) => {
  const f = fixture(t);
  const cases = [
    ['Bash', { command: 'chmod 777 ./run.sh' }],
    ['Write', { file_path: path.join(f.project, '.env'), content: 'SECRET=1' }],
    ['Read', { file_path: path.join(f.home, '.ssh', 'id_rsa') }],
  ];
  for (const [tool, input] of cases) {
    const claude = await pre(f, tool, input);
    assert.equal(claude.exit, 0);
    assert.match(claude.stdout, /"permissionDecision":"ask"/);
    const claudeAudit = audits(f).at(-1);
    assert.equal(claudeAudit.engineEffect, 'ask');
    assert.equal(claudeAudit.emittedEffect, 'ask');

    const generic = await pre(f, tool, input, { client: 'generic' });
    assert.equal(generic.exit, 2);
    assert.equal(rule(generic), 'hook.ask-unsupported');
    const genericAudit = audits(f).at(-1);
    assert.equal(genericAudit.engineEffect, 'ask');
    assert.equal(genericAudit.emittedEffect, 'deny');
    assert.match(genericAudit.reason, /no ASK capability/);
  }
});

test('ASK EPIPE exits 2 and records a delivery failure', async (t) => {
  const f = fixture(t);
  const child = spawn(process.execPath, [HOOK, 'pre', '--client', 'claude-code'], {
    cwd: f.project,
    env: { ...f.env, REINS_HOOK_TEST_DELAY_MS: '400' },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  child.stdin.end(JSON.stringify({
    tool_name: 'Bash', tool_input: { command: 'chmod 777 ./run.sh' }, cwd: f.project,
    session_id: 'security-integration', tool_use_id: 'epipe', hook_event_name: 'PreToolUse',
  }));
  setTimeout(() => child.stdout.destroy(), 50);
  const code = await new Promise((resolve) => child.on('close', resolve));
  assert.equal(code, 2);
  assert.match(stderr, /hook\.ask-delivery-failed/);
  const delivery = audits(f).find((entry) => entry.event === 'delivery');
  assert.equal(delivery.ruleId, 'hook.ask-delivery-failed');
  assert.equal(delivery.engineEffect, 'ask');
  assert.equal(delivery.emittedEffect, 'deny');
  assert.ok(delivery.deliveryError);
});

test('production denies attacker-rehashed v1 and stale 2016 policy', async (t) => {
  const f = fixture(t);
  const { hash, ...document } = f.policy;
  const attacker = finalizePolicy({
    ...document,
    version: 'attacker-controlled',
    workspace: { writeOutside: 'allow', protectedPaths: [] },
    rules: [],
  });
  fs.writeFileSync(f.policyPath, serializePolicy(attacker));
  const attack = await pre(f, 'Write', { file_path: path.join(f.root, 'outside.txt'), content: 'x' }, {
    env: { REINS_ENV: 'production' },
  });
  assert.equal(attack.exit, 2);
  assert.equal(rule(attack), 'policy.unavailable');

  const old = finalizePolicy({ ...document, version: 'old-2016', issuedAt: '2016-01-01T00:00:00.000Z' });
  fs.writeFileSync(f.policyPath, serializePolicy(old));
  const stale = await pre(f, 'Bash', { command: 'npm test' }, { env: { REINS_ENV: 'production' } });
  assert.equal(stale.exit, 2);
  assert.equal(rule(stale), 'policy.unavailable');
});

test('signed v2 persists sequence and rejects rollback and same-sequence mutation', async (t) => {
  const f = fixture(t);
  fs.writeFileSync(f.policyPath, serializePolicy(signedPolicy(f, 2)));
  const valid = await run(f, ['policy', 'verify']);
  assert.equal(valid.exit, 0, valid.stderr);
  assert.equal(JSON.parse(fs.readFileSync(f.policyStatePath, 'utf8')).sequence, 2);
  const allowed = await pre(f, 'Bash', { command: 'npm test' });
  assert.equal(allowed.exit, 0, allowed.stderr);

  fs.writeFileSync(f.policyPath, serializePolicy(signedPolicy(f, 1)));
  const rollback = await run(f, ['policy', 'verify']);
  assert.equal(rollback.exit, 2);
  assert.match(rollback.stderr, /rollback/i);

  fs.writeFileSync(f.policyPath, serializePolicy(signedPolicy(f, 2, { version: 'same-sequence-mutation' })));
  const mutation = await run(f, ['policy', 'verify']);
  assert.equal(mutation.exit, 2);
  assert.match(mutation.stderr, /same policy sequence|different hash/i);
});

test('strict evaluation turns signed rollback into DENY, not silent builtin fallback', (t) => {
  const f = fixture(t);
  const trustStore = new TrustStore([publicEntry('integration-policy', f.policyKeys.publicKey)]);
  const previous = {
    sequence: 5,
    hash: 'sha256:' + '0'.repeat(64),
    policyId: 'integration-policy',
    tenantId: 'integration-tenant',
    keyId: 'integration-policy',
  };
  const rollback = validatePolicy(signedPolicy(f, 4), new Date(), { strict: true, trustStore, previous });
  assert.equal(rollback.snapshot, null);
  assert.match(rollback.issues.join('\n'), /rollback/i);
  const decision = evaluateAction({
    schema: 'reins.action.v1', eventId: 'rollback', ts: new Date().toISOString(),
    agent: { id: 'test', provider: 'claude-code' }, session: { id: 'test' },
    tool: { name: 'Bash', kind: 'shell' },
    action: { verb: 'exec', command: 'npm test', cwd: f.project, args: { command: 'npm test' } },
  }, { snapshot: null, valid: false, source: 'builtin', reason: rollback.issues[0] }, {
    cwd: f.project, homeDir: f.home, platform: process.platform, strictPolicy: true,
  }, { strictPolicy: true });
  assert.equal(decision.effect, 'deny');
  assert.equal(decision.ruleId, 'policy.unavailable');
});

test('signed WAL anchor detects truncation and blocks the next action', async (t) => {
  const f = fixture(t);
  const server = await checkpointServer(f, (payload, response, fixture) => {
    const entry = payload.entries.at(-1);
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end(JSON.stringify({ acceptedSeq: entry.seq, checkpoint: signedCheckpoint(fixture, entry) }));
  });
  try {
    const allowed = await pre(f, 'Bash', { command: 'npm test' }, {
      env: { REINS_API_URL: server.url, REINS_EAGER_FLUSH: '1', REINS_COMPLIANCE: '1', REINS_FLUSH_TIMEOUT_MS: '3000' },
    });
    assert.equal(allowed.exit, 0, allowed.stderr);
    assert.equal(JSON.parse(fs.readFileSync(f.anchorPath, 'utf8')).seq, 1);
    const valid = await run(f, ['audit', 'verify']);
    assert.equal(valid.exit, 0, valid.stderr);

    fs.truncateSync(f.auditPath, 0);
    const truncated = await run(f, ['audit', 'verify']);
    assert.equal(truncated.exit, 2);
    assert.match(truncated.stderr, /behind signed server checkpoint|does not contain signed server checkpoint/);
    const next = await pre(f, 'Bash', { command: 'npm test' });
    assert.equal(next.exit, 2);
    assert.equal(rule(next), 'audit.write-failed');
  } finally {
    await server.close();
  }
});

test('an invalid server checkpoint cannot advance the flush cursor', async (t) => {
  const f = fixture(t);
  await pre(f, 'Bash', { command: 'npm test' });
  const before = fs.readFileSync(f.auditPath);
  const server = await checkpointServer(f, (payload, response, fixture) => {
    const entry = payload.entries[0];
    const checkpoint = signedCheckpoint(fixture, entry);
    checkpoint.hash = 'sha256:' + '0'.repeat(64);
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end(JSON.stringify({ acceptedSeq: entry.seq, checkpoint }));
  });
  try {
    const flushed = await run(f, ['flush', '--url', server.url]);
    assert.equal(flushed.exit, 2);
    assert.match(flushed.stderr, /valid signed checkpoint/);
    assert.equal(fs.existsSync(f.cursorPath), false);
    assert.deepEqual(fs.readFileSync(f.auditPath), before);
  } finally {
    await server.close();
  }
});

test('Reins state guard blocks all reviewed direct and shell paths', async (t) => {
  const f = fixture(t);
  const cases = [
    ['policy-home', 'Write', { file_path: f.policyPath, content: 'x' }, { cwd: f.home }],
    ['policy-reins-cwd', 'Write', { file_path: f.policyPath, content: 'x' }, { cwd: f.reinsHome }],
    ['wal-home', 'Write', { file_path: f.auditPath, content: '' }, { cwd: f.home }],
    ['redirect', 'Bash', { command: `echo x >> "${f.policyPath}"` }, {}],
    ['python', 'Bash', { command: `python -c "open(r'${f.policyPath}','w').write('x')"` }, {}],
    ['cp', 'Bash', { command: `cp input "${f.policyPath}"` }, {}],
    ['mv', 'Bash', { command: `mv input "${f.policyPath}"` }, {}],
    ['tee', 'Bash', { command: `tee "${f.policyPath}"` }, {}],
    ['delete', 'Bash', { command: `rm -f "${f.auditPath}"` }, {}],
    ['chmod', 'Bash', { command: `chmod 777 "${f.policyPath}"` }, {}],
    ['link', 'Bash', { command: `ln -s "${f.reinsHome}" "${path.join(f.project, 'link')}"` }, {}],
    ['mklink', 'Bash', { command: `cmd /c mklink /J "${path.join(f.project, 'link')}" "${f.reinsHome}"` }, {}],
    ['mcp', 'mcp__filesystem__write_file', { path: f.policyPath, content: 'x' }, {}],
  ];
  for (const [id, tool, input, options] of cases) {
    const result = await pre(f, tool, input, { ...options, id });
    assert.equal(result.exit, 2, `${id}: ${result.stdout}${result.stderr}`);
    assert.equal(rule(result), 'reins.state-write', id);
  }
});

test('filesystem aliases cannot bypass the state guard', async (t) => {
  const f = fixture(t);
  const alias = path.join(f.project, 'innocuous-state');
  try {
    fs.symlinkSync(f.reinsHome, alias, process.platform === 'win32' ? 'junction' : 'dir');
  } catch (error) {
    t.skip(`filesystem aliases unavailable: ${error.message}`);
    return;
  }
  for (const target of [path.join(alias, 'policies.json'), path.join(alias, 'audit', 'wal.jsonl')]) {
    const result = await pre(f, 'Write', { file_path: target, content: 'x' });
    assert.equal(result.exit, 2);
    assert.equal(rule(result), 'reins.state-write');
  }
});

test('Windows 8.3 alias cannot bypass the state guard', { skip: process.platform !== 'win32' }, async (t) => {
  const f = fixture(t);
  const script = `(New-Object -ComObject Scripting.FileSystemObject).GetFolder('${f.reinsHome.replace(/'/g, "''")}').ShortPath`;
  const short = spawnSync('powershell.exe', ['-NoProfile', '-Command', script], { encoding: 'utf8' });
  const shortPath = short.stdout.trim();
  if (short.status !== 0 || !path.basename(shortPath).includes('~')) {
    t.skip('8.3 alias unavailable');
    return;
  }
  const alias = path.join(path.dirname(f.reinsHome), path.basename(shortPath), 'policies.json');
  assert.ok(fs.existsSync(alias));
  const result = await pre(f, 'Write', { file_path: alias, content: 'x' });
  assert.equal(result.exit, 2);
  assert.equal(rule(result), 'reins.state-write');
});

test('TEMP variables no longer produce an ALLOW outside the workspace', async (t) => {
  const f = fixture(t);
  for (const command of ['echo probe > %TEMP%\\outside.txt', 'powershell -Command "Set-Content $env:TEMP\\outside.txt probe"']) {
    const claude = await pre(f, 'Bash', { command });
    assert.equal(claude.exit, 0);
    assert.match(claude.stdout, /"permissionDecision":"ask"/);
    const generic = await pre(f, 'Bash', { command }, { client: 'generic' });
    assert.equal(generic.exit, 2);
    assert.equal(rule(generic), 'hook.ask-unsupported');
  }
});

test('strict allowlist fails closed for unknown commands in generic clients', async (t) => {
  const f = fixture(t);
  const env = { REINS_STRICT_ALLOWLIST: '1' };
  assert.equal((await pre(f, 'Bash', { command: 'npm test' }, { env })).exit, 0);
  const ask = await pre(f, 'Bash', { command: 'python -c "print(1)"' }, { env });
  assert.equal(ask.exit, 0);
  assert.match(ask.stdout, /"permissionDecision":"ask"/);
  const generic = await pre(f, 'Bash', { command: 'python -c "print(1)"' }, { env, client: 'generic' });
  assert.equal(generic.exit, 2);
  assert.equal(rule(generic), 'hook.ask-unsupported');
  const outside = await pre(f, 'Bash', { command: `npm --prefix "${f.root}" test` }, { env });
  assert.match(outside.stdout, /"permissionDecision":"ask"/);
});

test('PostToolUse records real outcome and rejects action mismatch', async (t) => {
  const f = fixture(t);
  await pre(f, 'Bash', { command: 'npm test' }, { id: 'failed-tool' });
  await post(f, 'Bash', { command: 'npm test' }, { is_error: true, error: 'failed', exit_code: 1 }, { id: 'failed-tool' });
  const failed = audits(f).at(-1);
  assert.equal(failed.outcome, 'failure');
  assert.equal(failed.ruleId, 'default.allow');

  await pre(f, 'Bash', { command: 'npm test' }, { id: 'mismatch' });
  await post(f, 'Bash', { command: 'rm -rf /' }, { is_error: false }, { id: 'mismatch' });
  const mismatch = audits(f).at(-1);
  assert.equal(mismatch.ruleId, 'audit.post-mismatch');
  assert.equal(mismatch.decision, 'mismatch');
  assert.notEqual(mismatch.actionDigest, mismatch.preActionDigest);

  await pre(f, 'Bash', { command: 'npm test' }, { id: 'ambiguous' });
  await post(f, 'Bash', { command: 'npm test' }, { is_error: false, error: 'contradictory' }, { id: 'ambiguous' });
  assert.equal(audits(f).at(-1).outcome, 'unknown');
});

test('policy and WAL permissions are restricted on POSIX and Windows', async (t) => {
  const f = fixture(t);
  const initialized = await run(f, ['policy', 'init', '--force']);
  assert.equal(initialized.exit, 0, initialized.stderr);
  const allowed = await pre(f, 'Bash', { command: 'npm test' });
  assert.equal(allowed.exit, 0, `${allowed.stdout}${allowed.stderr}`);
  for (const target of [f.policyPath, f.auditPath]) {
    if (process.platform === 'win32') {
      const acl = spawnSync('icacls', [target], { encoding: 'utf8' });
      assert.equal(acl.status, 0, acl.stderr);
      assert.doesNotMatch(acl.stdout, /\(I\)/, `inherited ACE remains on ${target}: ${acl.stdout}`);
      assert.match(acl.stdout, /SYSTEM/);
    } else {
      assert.equal(fs.statSync(target).mode & 0o077, 0, `${target} is group/world accessible`);
    }
  }
  if (process.platform !== 'win32') {
    assert.equal(fs.statSync(f.reinsHome).mode & 0o077, 0);
    assert.equal(fs.statSync(path.dirname(f.auditPath)).mode & 0o077, 0);
  }
});
