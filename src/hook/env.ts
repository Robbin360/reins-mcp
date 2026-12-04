import os from 'node:os';
import path from 'node:path';

export interface HookEnvironment {
  homeDir: string;
  reinsHome: string;
  policyPath: string;
  policyStatePath: string;
  auditPath: string;
  cursorPath: string;
  auditAnchorPath: string;
  installationIdPath: string;
  protectedStatePaths: string[];
  platform: NodeJS.Platform;
  strict: boolean;
  strictAllowlist: boolean;
  client: string;
  deadlineMs: number;
  maxInputBytes: number;
  flushTimeoutMs: number;
  eagerFlush: boolean;
  apiUrl?: string;
  apiKey?: string;
  cwd: string;
}

export function hookEnvironment(
  env: NodeJS.ProcessEnv = process.env,
  argv: string[] = process.argv
): HookEnvironment {
  // Git Bash can set HOME to a POSIX-style path on Windows; USERPROFILE is the
  // path Windows APIs understand.
  const homeDir =
    process.platform === 'win32'
      ? env.USERPROFILE || env.HOME || os.homedir()
      : env.HOME || env.USERPROFILE || os.homedir();
  const reinsHome = env.REINS_HOME
    ? path.resolve(env.REINS_HOME)
    : path.join(homeDir, '.reins');
  const policyPath = env.REINS_POLICY_PATH
    ? path.resolve(env.REINS_POLICY_PATH)
    : path.join(reinsHome, 'policies.json');
  const auditPath = env.REINS_AUDIT_PATH
    ? path.resolve(env.REINS_AUDIT_PATH)
    : path.join(reinsHome, 'audit', 'wal.jsonl');
  const cursorPath = env.REINS_FLUSH_CURSOR
    ? path.resolve(env.REINS_FLUSH_CURSOR)
    : path.join(reinsHome, 'audit', 'flush-cursor.json');
  const policyStatePath = path.join(reinsHome, 'policy-state.json');
  const auditAnchorPath = path.join(reinsHome, 'audit', 'server-anchor.json');
  const installationIdPath = path.join(reinsHome, 'installation-id');
  const strict =
    env.REINS_ENV === 'production' ||
    env.REINS_ENV === 'sensitive' ||
    env.REINS_REQUIRE_POLICY === '1' ||
    env.REINS_SENSITIVITY === 'confidential' ||
    env.REINS_SENSITIVITY === 'restricted';
  const clientFlag = argv.indexOf('--client');
  const client = (clientFlag >= 0 ? argv[clientFlag + 1] : undefined) ?? env.REINS_CLIENT ?? 'generic';
  const apiUrl = env.REINS_API_URL;

  return {
    homeDir,
    reinsHome,
    policyPath,
    policyStatePath,
    auditPath,
    cursorPath,
    auditAnchorPath,
    installationIdPath,
    protectedStatePaths: [
      reinsHome,
      policyPath,
      policyStatePath,
      auditPath,
      cursorPath,
      auditAnchorPath,
      installationIdPath,
    ],
    platform: process.platform,
    strict,
    strictAllowlist: strict || env.REINS_STRICT_ALLOWLIST === '1',
    client,
    deadlineMs: parsePositiveInt(env.REINS_HOOK_DEADLINE_MS, 1500),
    maxInputBytes: parsePositiveInt(env.REINS_HOOK_MAX_INPUT_BYTES, 1024 * 1024),
    flushTimeoutMs: parsePositiveInt(env.REINS_FLUSH_TIMEOUT_MS, 1500),
    eagerFlush: Boolean(apiUrl) && env.REINS_EAGER_FLUSH !== '0',
    apiUrl,
    apiKey: env.REINS_API_KEY,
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
