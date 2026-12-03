import os from 'node:os';
import path from 'node:path';

export interface HookEnvironment {
  homeDir: string;
  reinsHome: string;
  policyPath: string;
  auditPath: string;
  cursorPath: string;
  installationIdPath: string;
  platform: NodeJS.Platform;
  strict: boolean;
  deadlineMs: number;
  maxInputBytes: number;
  cwd: string;
}

export function hookEnvironment(env: NodeJS.ProcessEnv = process.env): HookEnvironment {
  // Git Bash can set HOME to a POSIX-style path on Windows; USERPROFILE is the
  // path Windows APIs understand.
  const homeDir =
    process.platform === 'win32'
      ? env.USERPROFILE || env.HOME || os.homedir()
      : env.HOME || env.USERPROFILE || os.homedir();
  const reinsHome = env.REINS_HOME
    ? path.resolve(env.REINS_HOME)
    : path.join(homeDir, '.reins');
  return {
    homeDir,
    reinsHome,
    policyPath: env.REINS_POLICY_PATH
      ? path.resolve(env.REINS_POLICY_PATH)
      : path.join(reinsHome, 'policies.json'),
    auditPath: env.REINS_AUDIT_PATH
      ? path.resolve(env.REINS_AUDIT_PATH)
      : path.join(reinsHome, 'audit', 'wal.jsonl'),
    cursorPath: env.REINS_FLUSH_CURSOR
      ? path.resolve(env.REINS_FLUSH_CURSOR)
      : path.join(reinsHome, 'audit', 'flush-cursor.json'),
    installationIdPath: path.join(reinsHome, 'installation-id'),
    platform: process.platform,
    strict:
      env.REINS_ENV === 'production' ||
      env.REINS_ENV === 'sensitive' ||
      env.REINS_REQUIRE_POLICY === '1' ||
      env.REINS_SENSITIVITY === 'confidential' ||
      env.REINS_SENSITIVITY === 'restricted',
    deadlineMs: parsePositiveInt(env.REINS_HOOK_DEADLINE_MS, 1500),
    maxInputBytes: parsePositiveInt(env.REINS_HOOK_MAX_INPUT_BYTES, 1024 * 1024),
    cwd: process.cwd(),
  };
}

function parsePositiveInt(value: string | undefined, fallback: number): number {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

/** Synchronous sleep; used only by the fault-injection harness. */
export function sleepSync(ms: number): void {
  if (ms <= 0) return;
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}
