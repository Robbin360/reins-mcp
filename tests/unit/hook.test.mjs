import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createBaselinePolicy, validatePolicy } from '../../build/policy-engine/index.js';
import { appendAudit, findDecisionByToolUseId, readAuditEntries, verifyAuditFile } from '../../build/hook/audit.js';
import { installHook } from '../../build/hook/install.js';

function tempEnvironment() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'reins-unit-'));
  return {
    root,
    homeDir: path.join(root, 'home'),
    reinsHome: path.join(root, 'reins'),
    policyPath: path.join(root, 'reins', 'policies.json'),
    auditPath: path.join(root, 'reins', 'audit', 'wal.jsonl'),
    cursorPath: path.join(root, 'reins', 'audit', 'flush-cursor.json'),
    installationIdPath: path.join(root, 'reins', 'installation-id'),
    platform: process.platform,
    strict: false,
    deadlineMs: 1500,
    maxInputBytes: 1024 * 1024,
    cwd: root,
  };
}

test('audit WAL chains records and detects edits', () => {
  const env = tempEnvironment();
  appendAudit({ event: 'decision', tool: 'Bash', toolUseId: 'a', agent: 'test', cwd: env.cwd, actionDigest: 'sha256:1', actionPreview: 'npm test', decision: 'ALLOW', effect: 'allow' }, env);
  appendAudit({ event: 'decision', tool: 'Bash', toolUseId: 'b', agent: 'test', cwd: env.cwd, actionDigest: 'sha256:2', actionPreview: 'rm -rf /', decision: 'DENY', effect: 'deny' }, env);
  appendAudit({ event: 'tool.completed', tool: 'Bash', toolUseId: 'a', agent: 'test', cwd: env.cwd, actionDigest: 'sha256:1', decision: 'observed', effect: 'allow', responseDigest: 'sha256:3' }, env);

  const verified = verifyAuditFile(env.auditPath);
  assert.equal(verified.ok, true);
  assert.equal(verified.entries, 3);
  assert.equal(verified.lastSeq, 3);
  assert.equal(findDecisionByToolUseId(env.auditPath, 'b')?.decision, 'DENY');
  assert.equal(readAuditEntries(env.auditPath, 1)[0].seq, 3);

  const lines = fs.readFileSync(env.auditPath, 'utf8').trim().split('\n');
  const first = JSON.parse(lines[0]);
  first.decision = 'TAMPERED';
  lines[0] = JSON.stringify(first);
  fs.writeFileSync(env.auditPath, `${lines.join('\n')}\n`);
  const tampered = verifyAuditFile(env.auditPath);
  assert.equal(tampered.ok, false);
  assert.ok(tampered.errors.some((error) => error.includes('hash mismatch')));
  fs.rmSync(env.root, { recursive: true, force: true });
});

test('installer is idempotent and preserves unrelated hooks', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'reins-install-unit-'));
  const settingsPath = path.join(root, '.claude', 'settings.json');
  fs.mkdirSync(path.dirname(settingsPath), { recursive: true });
  fs.writeFileSync(
    settingsPath,
    JSON.stringify({ hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'other' }] }] } })
  );
  installHook({ settingsPath });
  installHook({ settingsPath });
  const settings = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
  assert.equal(settings.hooks.PreToolUse.length, 2);
  assert.equal(settings.hooks.PostToolUse.length, 1);
  assert.equal(
    settings.hooks.PreToolUse.filter((entry) => entry.hooks?.[0]?.command.includes('reins-hook')).length,
    1
  );
  assert.ok(settings.hooks.PreToolUse.some((entry) => entry.hooks?.[0]?.command === 'other'));
  fs.rmSync(root, { recursive: true, force: true });
});

test('baseline policy hash validates', () => {
  const policy = createBaselinePolicy({ protectedPaths: ['/tmp/protected'] });
  const result = validatePolicy(policy);
  assert.equal(result.snapshot?.hash, policy.hash);
  assert.equal(result.issues.length, 0);
});
