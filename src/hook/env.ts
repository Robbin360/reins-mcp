import fs from 'node:fs';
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
  localHeadPath: string;
  workerLockPath: string;
  auditConflictPath: string;
  hookFallbackLogPath: string;
  installationTokenPath: string;
  installationToken?: string;
  installationIdPath: string;
  protectedStatePaths: string[];
  platform: NodeJS.Platform;
  strict: boolean;
  strictAllowlist: boolean;
  client: string;
  deadlineMs: number;
  maxInputBytes: number;
  flushTimeoutMs: number;
  flushAttempts: number;
  flushBackoffMs: number;
  auditMaxEntries: number;
  auditMaxBytes: number;
  eagerFlush: boolean;
  asyncFlush: boolean;
  compliance: boolean;
  apiUrl?: string;
  apiKey?: string;
  cwd: string;
}

export const REINS_HOME_DIR_NAME = '.remand';
export const LEGACY_REINS_HOME_DIR_NAME = '.reins';

/**
 * One-time migration from the legacy ~/.reins state directory to ~/.remand.
 * Rename, not delete: the old directory disappears on success only because it
 * became the canonical ~/.remand directory. If both exist, ~/.remand wins and
 * the operator gets an explicit duplicate-state warning.
 */
export function migrateLegacyReinsHome(homeDir: string): void {
  const canonical = path.join(homeDir, REINS_HOME_DIR_NAME);
  const legacy = path.join(homeDir, LEGACY_REINS_HOME_DIR_NAME);
  if (!fs.existsSync(legacy)) return;
  if (fs.existsSync(canonical)) {
    console.error('duplicate state: found ~/.reins and ~/.remand; using ~/.remand as canonical and leaving ~/.reins untouched');
    return;
  }
  try {
    fs.mkdirSync(homeDir, { recursive: true });
    fs.renameSync(legacy, canonical);
    console.error('migrated state from ~/.reins to ~/.remand');
  } catch (error) {
    console.error(`could not migrate state from ~/.reins to ~/.remand: ${error instanceof Error ? error.message : String(error)}`);
  }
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
  if (!env.REINS_HOME) migrateLegacyReinsHome(homeDir);
  const reinsHome = env.REINS_HOME
    ? path.resolve(env.REINS_HOME)
    : path.join(homeDir, REINS_HOME_DIR_NAME);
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
  const localHeadPath = path.join(reinsHome, 'audit', 'local-head.json');
  const workerLockPath = path.join(reinsHome, 'audit', 'flush-worker.lock');
  const auditConflictPath = path.join(reinsHome, 'audit', 'delivery-conflict.json');
  const installationIdPath = path.join(reinsHome, 'installation-id');
  const installationTokenPath = path.join(reinsHome, 'installation-token');
  const hookFallbackLogPath = env.REINS_HOOK_FALLBACK_LOG
    ? path.resolve(env.REINS_HOOK_FALLBACK_LOG)
    : path.join(reinsHome, 'hook-fallback.log');
  const strict =
    env.REINS_ENV === 'production' ||
    env.REINS_ENV === 'sensitive' ||
    env.REINS_REQUIRE_POLICY === '1' ||
    env.REINS_SENSITIVITY === 'confidential' ||
    env.REINS_SENSITIVITY === 'restricted';
  const clientFlag = argv.indexOf('--client');
  const client = (clientFlag >= 0 ? argv[clientFlag + 1] : undefined) ?? env.REINS_CLIENT ?? 'generic';
  const apiUrl = env.REINS_API_URL;
  const compliance = env.REINS_COMPLIANCE === '1' || env.REINS_MODE === 'compliance';
  const eagerFlush = Boolean(apiUrl) && (compliance || env.REINS_EAGER_FLUSH === '1');

  return {
    homeDir,
    reinsHome,
    policyPath,
    policyStatePath,
    auditPath,
    cursorPath,
    auditAnchorPath,
    localHeadPath,
    workerLockPath,
    auditConflictPath,
    hookFallbackLogPath,
    installationTokenPath,
    installationToken: env.REINS_INSTALLATION_TOKEN ?? readTrimmedFile(installationTokenPath),
    installationIdPath,
    protectedStatePaths: [
      reinsHome,
      policyPath,
      policyStatePath,
      auditPath,
      cursorPath,
      auditAnchorPath,
      localHeadPath,
      workerLockPath,
      auditConflictPath,
      installationTokenPath,
      installationIdPath,
    ],
    platform: process.platform,
    strict,
    strictAllowlist: strict || env.REINS_STRICT_ALLOWLIST === '1',
    client,
    deadlineMs: parsePositiveInt(env.REINS_HOOK_DEADLINE_MS, 1500),
    maxInputBytes: parsePositiveInt(env.REINS_HOOK_MAX_INPUT_BYTES, 1024 * 1024),
    flushTimeoutMs: parsePositiveInt(env.REINS_FLUSH_TIMEOUT_MS, 1500),
    flushAttempts: parsePositiveInt(env.REINS_FLUSH_ATTEMPTS, 3),
    flushBackoffMs: parseNonNegativeInt(env.REINS_FLUSH_BACKOFF_MS, 250),
    auditMaxEntries: parseNonNegativeInt(env.REINS_AUDIT_MAX_ENTRIES, 50_000),
    auditMaxBytes: parseNonNegativeInt(env.REINS_AUDIT_MAX_BYTES, 64 * 1024 * 1024),
    eagerFlush,
    asyncFlush: Boolean(apiUrl) && !eagerFlush && env.REINS_ASYNC_FLUSH !== '0',
    compliance,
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

function parseNonNegativeInt(value: string | undefined, fallback: number): number {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
}

function readTrimmedFile(filePath: string): string | undefined {
  try {
    const value = fs.readFileSync(filePath, 'utf8').trim();
    return value.length > 0 ? value : undefined;
  } catch {
    return undefined;
  }
}

/** Synchronous sleep; used only by the fault-injection harness. */
export function sleepSync(ms: number): void {
  if (ms <= 0) return;
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}
