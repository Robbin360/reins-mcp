import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

const HOOK = path.resolve('build/bin/reins-hook.js');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'reins-remand-state-'));
  const home = path.join(root, 'home');
  const project = path.join(root, 'project');
  fs.mkdirSync(project, { recursive: true });
  const env = { ...process.env };
  for (const key of Object.keys(env)) if (key.startsWith('REINS_')) delete env[key];
  Object.assign(env, { HOME: home, USERPROFILE: home });
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return { root, home, project, reinsHome: path.join(home, '.remand'), env };
}

function run(f, args, input, extraEnv = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [HOOK, ...args], {
      cwd: f.project,
      env: { ...f.env, ...extraEnv },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', reject);
    child.on('close', (exit) => resolve({ exit, stdout, stderr }));
    child.stdin.end(input);
  });
}

const payload = JSON.stringify({
  tool_name: 'Bash',
  tool_input: { command: 'npm test' },
  session_id: 'remand-state-path',
  hook_event_name: 'PreToolUse',
});

test('install and hook state live under ~/.remand', async (t) => {
  const f = fixture(t);
  assert.equal((await run(f, ['install', '--settings', path.join(f.root, 'settings.json')])).exit, 0);
  assert.equal((await run(f, ['policy', 'init'])).exit, 0);

  assert.ok(fs.existsSync(path.join(f.reinsHome, 'installation-id')), 'installation id must live under ~/.remand');
  assert.ok(fs.existsSync(path.join(f.reinsHome, 'policies.json')), 'policy must live under ~/.remand');

  const pre = await run(f, ['pre', '--client', 'claude-code'], payload);
  assert.equal(pre.exit, 0, pre.stderr);
  assert.ok(fs.existsSync(path.join(f.reinsHome, 'audit', 'wal.jsonl')), 'WAL must live under ~/.remand');
});

test('legacy ~/.reins state is migrated to ~/.remand, not deleted', async (t) => {
  const f = fixture(t);
  const legacyHome = path.join(f.home, '.reins');
  fs.mkdirSync(path.join(legacyHome, 'audit'), { recursive: true });
  const walLine = '{"schema":"reins.audit.v1","legacy":"state"}\n';
  fs.writeFileSync(path.join(legacyHome, 'audit', 'wal.jsonl'), walLine);
  fs.writeFileSync(path.join(legacyHome, 'installation-token'), 'legacy-token-placeholder\n');

  const result = await run(f, ['policy', 'path']);
  assert.equal(result.exit, 0, result.stderr);
  assert.match(result.stderr, /migrated state from ~\/\.reins to ~\/\.remand/);

  assert.ok(fs.existsSync(path.join(f.reinsHome, 'audit', 'wal.jsonl')));
  assert.equal(fs.readFileSync(path.join(f.reinsHome, 'audit', 'wal.jsonl'), 'utf8'), walLine);
  assert.equal(fs.existsSync(legacyHome), false, 'legacy directory must be moved, not copied and left behind');
});

test('WAL lock under ~/.remand writes fallback to ~/.remand', async (t) => {
  const f = fixture(t);
  assert.equal((await run(f, ['install', '--settings', path.join(f.root, 'settings.json')])).exit, 0);
  assert.equal((await run(f, ['policy', 'init'])).exit, 0);

  const lockPath = path.join(f.reinsHome, 'audit', 'wal.jsonl.lock');
  fs.mkdirSync(lockPath, { recursive: true });
  const pre = await run(f, ['pre', '--client', 'claude-code'], payload);
  assert.equal(pre.exit, 2);
  assert.match(pre.stderr, /audit WAL is locked/);

  const fallbackLogPath = path.join(f.reinsHome, 'hook-fallback.log');
  assert.ok(fs.existsSync(fallbackLogPath), 'fallback log must live under ~/.remand');
  const lines = fs.readFileSync(fallbackLogPath, 'utf8').split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line));
  assert.equal(lines[0].event, 'hook.failed');
});