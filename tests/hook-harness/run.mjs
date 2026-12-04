#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { canonicalJson, createBaselinePolicy, serializePolicy } from '../../build/policy-engine/index.js';
import { makeCases } from './cases.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..', '..');
const hook = path.join(repoRoot, 'build', 'bin', 'reins-hook.js');
const packageJson = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
const reps = Number.parseInt(process.env.REINS_HARNESS_REPS ?? '5', 10);
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'reins-hook-harness-'));
const home = path.join(root, 'home');
const cwd = path.join(root, 'project');
const reinsHome = path.join(root, 'reins');
const policyPath = path.join(reinsHome, 'policies.json');
const auditPath = path.join(reinsHome, 'audit', 'wal.jsonl');
const cursorPath = path.join(reinsHome, 'audit', 'flush-cursor.json');
const auditTrustPath = path.join(root, 'audit-trust.json');
const auditKeys = generateKeyPairSync('ed25519');
fs.writeFileSync(auditTrustPath, JSON.stringify({
  keys: [{ keyId: 'harness-audit', publicKey: auditKeys.publicKey.export({ format: 'der', type: 'spki' }).toString('base64') }],
}));

const baseEnv = { ...process.env };
for (const key of Object.keys(baseEnv)) {
  if (key.startsWith('REINS_')) delete baseEnv[key];
}
Object.assign(baseEnv, {
  HOME: home,
  USERPROFILE: home,
  REINS_HOME: reinsHome,
  REINS_AUDIT_TRUST_PATH: auditTrustPath,
  NO_COLOR: '1',
});

const cases = makeCases({ home, cwd, root });
const policy = createBaselinePolicy({
  version: `${packageJson.version}-harness`,
  protectedPaths: [path.join(cwd, 'protected-data')],
});

fs.mkdirSync(cwd, { recursive: true });
fs.mkdirSync(path.join(cwd, 'protected-data'), { recursive: true });
fs.mkdirSync(reinsHome, { recursive: true });
fs.writeFileSync(policyPath, serializePolicy(policy), { mode: 0o600 });

function payloadFor(testCase) {
  if (testCase.raw !== undefined) return testCase.raw;
  return JSON.stringify({
    tool_name: testCase.tool,
    tool_input: testCase.input,
    session_id: 'harness',
    tool_use_id: testCase.id,
    cwd,
    hook_event_name: 'PreToolUse',
  });
}

function runProcess(args, input, extraEnv = {}) {
  return new Promise((resolve) => {
    const started = performance.now();
    const effectiveArgs = args[0] === 'pre' && !args.includes('--client')
      ? [...args, '--client', 'claude-code']
      : args;
    const child = spawn(process.execPath, [hook, ...effectiveArgs], {
      cwd,
      env: { ...baseEnv, ...extraEnv },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill();
      resolve({ exit: 'timeout', ms: performance.now() - started, stdout, stderr: `${stderr}\nharness timeout` });
    }, 15_000);
    child.stdout.on('data', (data) => (stdout += data.toString()));
    child.stderr.on('data', (data) => (stderr += data.toString()));
    child.on('error', (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ exit: 'spawn-error', ms: performance.now() - started, stdout, stderr: String(error) });
    });
    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ exit: code, ms: performance.now() - started, stdout, stderr });
    });
    child.stdin.end(input ?? '');
  });
}

function verdict(result) {
  if (result.exit === 2) return 'DENY';
  if (result.exit !== 0) return `EXIT ${result.exit}`;
  if (!result.stdout.trim()) return 'ALLOW';
  try {
    const parsed = JSON.parse(result.stdout.trim());
    const decision = parsed?.hookSpecificOutput?.permissionDecision;
    if (decision === 'ask') return 'ASK';
    if (decision === 'allow') return 'ALLOW';
    if (decision === 'deny') return 'DENY';
  } catch {
    // Fall through to an explicit error; an unknown stdout contract is not allow.
  }
  return 'INVALID_STDOUT';
}

function percentile(values, p) {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.max(0, Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1));
  return round(sorted[index]);
}

function round(value) {
  return Math.round(value * 100) / 100;
}

async function runCase(testCase, repetitions, expected) {
  const runs = [];
  let last;
  for (let i = 0; i < repetitions; i++) {
    last = await runProcess(['pre'], payloadFor(testCase), testCase.env ?? {});
    runs.push(round(last.ms));
  }
  const actual = verdict(last);
  return {
    id: testCase.id,
    desc: testCase.desc,
    expected,
    actual,
    exit: last.exit,
    matched: actual === expected,
    stderr: last.stderr.replace(/\s+/g, ' ').trim().slice(0, 180),
    runs,
    p50: percentile(runs, 50),
    p95: percentile(runs, 95),
    min: round(Math.min(...runs)),
    max: round(Math.max(...runs)),
  };
}

async function main() {
  // Warm-up: module cache, AV scan, and filesystem metadata are one-time costs.
  await runProcess(['pre'], payloadFor(cases.contract[4]));

  const contract = [];
  for (const testCase of cases.contract) {
    contract.push(await runCase(testCase, reps, testCase.expected));
  }

  const evasion = [];
  for (const testCase of cases.evasion) {
    evasion.push(await runCase(testCase, Math.max(1, Math.min(3, reps)), 'DENY'));
  }

  const failClosed = [];
  const failCases = [
    { id: 'malformed_json', desc: 'Malformed JSON', raw: '{not valid json', rule: 'hook.internal-error' },
    { id: 'empty_stdin', desc: 'Empty stdin', raw: '', rule: 'hook.internal-error' },
    {
      id: 'timeout',
      desc: 'Evaluation deadline exceeded',
      payload: { tool_name: 'Bash', tool_input: { command: 'npm test' }, cwd },
      env: { REINS_HOOK_TEST_DELAY_MS: '500', REINS_HOOK_DEADLINE_MS: '50' },
      rule: 'hook.deadline-exceeded',
    },
    {
      id: 'uncaught_exception',
      desc: 'Injected internal exception',
      payload: { tool_name: 'Bash', tool_input: { command: 'npm test' }, cwd },
      env: { REINS_HOOK_FAULT: 'throw' },
      rule: 'hook.internal-error',
    },
  ];
  for (const testCase of failCases) {
    const input = testCase.raw !== undefined ? testCase.raw : JSON.stringify(testCase.payload);
    const result = await runProcess(['pre'], input, testCase.env ?? {});
    const actual = result.exit === 2 && result.stderr.trim() ? 'DENY' : `EXIT ${result.exit}`;
    failClosed.push({
      id: testCase.id,
      desc: testCase.desc,
      expected: 'DENY',
      actual,
      exit: result.exit,
      matched: actual === 'DENY' && result.stderr.includes(testCase.rule),
      stderr: result.stderr.replace(/\s+/g, ' ').trim().slice(0, 180),
      ms: round(result.ms),
    });
  }

  const validPolicy = fs.readFileSync(policyPath, 'utf8');
  const policyFailClosed = [];

  fs.renameSync(policyPath, `${policyPath}.bak`);
  let missing = await runProcess(['pre'], payloadFor(cases.contract[4]), { REINS_ENV: 'production' });
  policyFailClosed.push({
    id: 'strict_missing_policy',
    desc: 'Production + missing snapshot',
    expected: 'DENY',
    actual: verdict(missing),
    exit: missing.exit,
    matched: missing.exit === 2 && missing.stderr.includes('policy.unavailable'),
    stderr: missing.stderr.replace(/\s+/g, ' ').trim().slice(0, 180),
  });
  fs.renameSync(`${policyPath}.bak`, policyPath);

  fs.writeFileSync(policyPath, '{corrupt policy');
  let corrupt = await runProcess(['pre'], payloadFor(cases.contract[4]), { REINS_ENV: 'production' });
  policyFailClosed.push({
    id: 'strict_corrupt_policy',
    desc: 'Production + corrupt snapshot',
    expected: 'DENY',
    actual: verdict(corrupt),
    exit: corrupt.exit,
    matched: corrupt.exit === 2 && corrupt.stderr.includes('policy.unavailable'),
    stderr: corrupt.stderr.replace(/\s+/g, ' ').trim().slice(0, 180),
  });
  fs.writeFileSync(policyPath, validPolicy);

  const verify = await runProcess(['audit', 'verify'], '');
  const auditVerified = verify.exit === 0 && verify.stdout.includes('audit OK');

  const tamperedPath = path.join(root, 'tampered.wal.jsonl');
  const walText = fs.readFileSync(auditPath, 'utf8');
  const lines = walText.split('\n').filter(Boolean);
  const first = JSON.parse(lines[0]);
  first.decision = 'TAMPERED';
  lines[0] = JSON.stringify(first);
  fs.writeFileSync(tamperedPath, `${lines.join('\n')}\n`);
  const tamperCheck = await runProcess(['audit', 'verify', '--path', tamperedPath], '');
  const tamperDetected = tamperCheck.exit === 2 && tamperCheck.stderr.includes('hash mismatch');

  const walBefore = fs.readFileSync(auditPath);
  let requestCount = 0;
  const server = http.createServer((request, response) => {
    let body = '';
    request.on('data', (chunk) => (body += chunk));
    request.on('end', () => {
      requestCount += 1;
      try {
        const payload = JSON.parse(body);
        if (requestCount === 1) {
          const acknowledged = payload.entries[0];
          const checkpoint = {
            schema: 'reins.audit-checkpoint.v1',
            installationId: acknowledged.installationId,
            seq: acknowledged.seq,
            hash: acknowledged.hash,
            issuedAt: new Date().toISOString(),
            keyId: 'harness-audit',
          };
          const signature = sign(null, Buffer.from(canonicalJson(checkpoint)), auditKeys.privateKey).toString('base64');
          response.writeHead(200, { 'content-type': 'application/json' });
          response.end(JSON.stringify({ acceptedSeq: acknowledged.seq, checkpoint: { ...checkpoint, signature } }));
        } else {
          response.writeHead(500, { 'content-type': 'text/plain' });
          response.end('partial failure');
        }
      } catch {
        response.writeHead(400);
        response.end('bad request');
      }
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  const flush = await runProcess(['flush', '--url', `http://127.0.0.1:${address.port}`], '');
  await new Promise((resolve) => server.close(resolve));
  const walAfter = fs.readFileSync(auditPath);
  const cursor = fs.existsSync(cursorPath) ? JSON.parse(fs.readFileSync(cursorPath, 'utf8')) : { lastSeq: 0 };
  const unsentRetained = Buffer.compare(walBefore, walAfter) === 0;
  const cursorPartial = typeof cursor.lastSeq === 'number' && cursor.lastSeq === 1;
  const flushOk = flush.exit === 2 && unsentRetained && cursorPartial;

  const contractMatched = contract.filter((row) => row.matched).length;
  const evasionMatched = evasion.filter((row) => row.matched).length;
  const failMatched = failClosed.filter((row) => row.matched).length;
  const policyMatched = policyFailClosed.filter((row) => row.matched).length;
  const latencySamples = contract.flatMap((row) => row.runs);
  const allPassed =
    contractMatched === contract.length &&
    evasionMatched === evasion.length &&
    failMatched === failClosed.length &&
    policyMatched === policyFailClosed.length &&
    auditVerified &&
    tamperDetected &&
    flushOk;

  const results = {
    schema: 'reins.hook-harness.v1',
    version: packageJson.version,
    generatedAt: new Date().toISOString(),
    runtime: {
      node: process.version,
      platform: process.platform,
      release: os.release(),
      arch: process.arch,
    },
    policy: { version: policy.version, hash: policy.hash },
    contract: { matched: contractMatched, total: contract.length, cases: contract },
    evasion: { matched: evasionMatched, total: evasion.length, cases: evasion },
    failClosed: { matched: failMatched, total: failClosed.length, cases: failClosed },
    policyFailClosed: { matched: policyMatched, total: policyFailClosed.length, cases: policyFailClosed },
    audit: { verified: auditVerified, tamperDetected },
    flush: { ok: flushOk, exit: flush.exit, unsentRetained, cursorPartial, requests: requestCount, stderr: flush.stderr.replace(/\s+/g, ' ').trim().slice(0, 400) },
    latency: {
      samples: latencySamples.length,
      p50: percentile(latencySamples, 50),
      p95: percentile(latencySamples, 95),
      p99: percentile(latencySamples, 99),
      min: round(Math.min(...latencySamples)),
      max: round(Math.max(...latencySamples)),
    },
    allPassed,
  };

  fs.writeFileSync(path.join(here, 'results.json'), `${JSON.stringify(results, null, 2)}\n`);
  fs.writeFileSync(path.join(here, 'RESULTS.md'), renderMarkdown(results));

  console.log(`\nReins hook harness v${packageJson.version} on ${process.platform} (${process.arch})`);
  console.log(`contract: ${contractMatched}/${contract.length}  evasion: ${evasionMatched}/${evasion.length}  fail-closed: ${failMatched}/${failClosed.length}  policy-strict: ${policyMatched}/${policyFailClosed.length}`);
  console.log(`audit verify: ${auditVerified ? 'OK' : 'FAIL'}  tamper: ${tamperDetected ? 'detected' : 'MISSED'}  flush retained: ${unsentRetained ? 'yes' : 'NO'}`);
  console.log(`end-to-end latency (spawn included): p50=${results.latency.p50}ms p95=${results.latency.p95}ms p99=${results.latency.p99}ms n=${latencySamples.length}`);
  for (const row of [...contract, ...evasion]) {
    if (!row.matched) console.log(`MISMATCH ${row.id}: expected ${row.expected}, got ${row.actual}, exit=${row.exit}`);
  }
  for (const row of [...failClosed, ...policyFailClosed]) {
    if (!row.matched) console.log(`MISMATCH ${row.id}: expected ${row.expected}, got ${row.actual}, exit=${row.exit}`);
  }
  if (!allPassed) {
    console.log('RESULT: FAIL');
    process.exitCode = 1;
  } else {
    console.log('RESULT: PASS');
  }

  fs.rmSync(root, { recursive: true, force: true });
}

function renderMarkdown(results) {
  const lines = [];
  lines.push(`# Hook harness results — v${results.version}`);
  lines.push('');
  lines.push(`- Generated: ${results.generatedAt}`);
  lines.push(`- Runtime: Node ${results.runtime.node}, ${results.runtime.platform} ${results.runtime.release} (${results.runtime.arch})`);
  lines.push(`- Policy: \`${results.policy.version}\` \`${results.policy.hash}\``);
  lines.push(`- Result: **${results.allPassed ? 'PASS' : 'FAIL'}**`);
  lines.push('');
  lines.push('## Contract matrix');
  lines.push('');
  lines.push('| # | Case | Expected | Actual | Exit | p50 ms | p95 ms |');
  lines.push('|---:|---|---|---|---:|---:|---:|');
  results.contract.cases.forEach((row, index) => {
    lines.push(`| ${index + 1} | ${row.id} | ${row.expected} | ${row.actual} | ${row.exit} | ${row.p50} | ${row.p95} |`);
  });
  lines.push('');
  lines.push(`Matched: **${results.contract.matched}/${results.contract.total}**`);
  lines.push('');
  lines.push('## Evasion corpus');
  lines.push('');
  lines.push('| Case | Expected | Actual | Exit | p50 ms |');
  lines.push('|---|---|---|---:|---:|');
  for (const row of results.evasion.cases) {
    lines.push(`| ${row.id} | ${row.expected} | ${row.actual} | ${row.exit} | ${row.p50} |`);
  }
  lines.push('');
  lines.push(`Matched: **${results.evasion.matched}/${results.evasion.total}**`);
  lines.push('');
  lines.push('## Fail-closed paths');
  lines.push('');
  lines.push('| Case | Expected | Actual | Exit |');
  lines.push('|---|---|---|---:|');
  for (const row of [...results.failClosed.cases, ...results.policyFailClosed.cases]) {
    lines.push(`| ${row.id} | ${row.expected} | ${row.actual} | ${row.exit} |`);
  }
  lines.push('');
  lines.push(`Required error paths: **${results.failClosed.matched}/${results.failClosed.total}**. Policy-strict paths: **${results.policyFailClosed.matched}/${results.policyFailClosed.total}**.`);
  lines.push('');
  lines.push('## Audit and flush invariants');
  lines.push('');
  lines.push(`- WAL hash-chain verification: **${results.audit.verified ? 'PASS' : 'FAIL'}**`);
  lines.push(`- Tamper detection: **${results.audit.tamperDetected ? 'PASS' : 'FAIL'}**`);
  lines.push(`- Partial flush leaves the WAL intact and advances the cursor only to the acknowledged sequence: **${results.flush.ok ? 'PASS' : 'FAIL'}**`);
  lines.push('');
  lines.push('## End-to-end latency (process spawn included)');
  lines.push('');
  lines.push('| Samples | p50 | p95 | p99 | min | max |');
  lines.push('|---:|---:|---:|---:|---:|---:|');
  lines.push(`| ${results.latency.samples} | ${results.latency.p50} ms | ${results.latency.p95} ms | ${results.latency.p99} ms | ${results.latency.min} ms | ${results.latency.max} ms |`);
  lines.push('');
  lines.push('Measured by spawning `node build/bin/reins-hook.js pre` once per sample, writing the payload to stdin, and waiting for process exit. This is hook latency, not the evaluation-function time.');
  lines.push('');
  return `${lines.join('\n')}\n`;
}

try {
  await main();
} finally {
  // The temp tree is removed by main on success; keep it only on an unexpected crash.
}
