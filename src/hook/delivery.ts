import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { appendAudit, flushAudit, hasPendingAudit, NonRetryableAuditError, type FlushResult } from './audit.js';
import type { HookEnvironment } from './env.js';

export type AsyncFlushStart = 'started' | 'active' | 'idle' | 'disabled';

export function startAsyncFlush(environment: HookEnvironment): AsyncFlushStart {
  if (!environment.asyncFlush || !environment.apiUrl) return 'disabled';
  if (environment.auditConflictPath && fs.existsSync(environment.auditConflictPath)) return 'disabled';
  if (workerIsActive(environment.workerLockPath)) return 'active';
  if (!hasPendingAudit(environment)) return 'idle';
  if (!acquireWorkerLock(environment.workerLockPath)) return 'active';
  try {
    const moduleDir = path.dirname(fileURLToPath(import.meta.url));
    const bin = path.resolve(moduleDir, '..', 'bin', 'reins-hook.js');
    const child = spawn(
      process.execPath,
      [bin, 'flush', '--background', '--worker-lock-held', '--url', environment.apiUrl],
      {
        cwd: environment.cwd,
        env: process.env,
        detached: true,
        stdio: 'ignore',
        windowsHide: true,
      }
    );
    child.on('error', (error) => {
      releaseWorkerLock(environment.workerLockPath);
      recordAsyncFailure(environment, error);
    });
    child.unref();
    return 'started';
  } catch (error) {
    releaseWorkerLock(environment.workerLockPath);
    recordAsyncFailure(environment, error);
    return 'disabled';
  }
}

function releaseWorkerLock(lockPath: string): void {
  try {
    fs.rmdirSync(lockPath);
  } catch {
    // A stale lock can be reclaimed by the next worker.
  }
}

function workerIsActive(lockPath: string): boolean {
  try {
    return Date.now() - fs.statSync(lockPath).mtimeMs <= 60_000;
  } catch {
    return false;
  }
}

export async function runBackgroundFlush(
  environment: HookEnvironment,
  baseUrl: string,
  apiKey?: string,
  lockAlreadyHeld = false
): Promise<FlushResult | null> {
  if (environment.auditConflictPath && fs.existsSync(environment.auditConflictPath)) {
    if (lockAlreadyHeld) releaseWorkerLock(environment.workerLockPath);
    return null;
  }
  const lock = lockAlreadyHeld || acquireWorkerLock(environment.workerLockPath);
  if (!lock) return null;
  try {
    return await flushWithRetry(environment, baseUrl, apiKey, environment.flushAttempts);
  } catch (error) {
    if (error instanceof NonRetryableAuditError) writeDeliveryConflict(environment, error);
    recordAsyncFailure(environment, error);
    throw error;
  } finally {
    releaseWorkerLock(environment.workerLockPath);
  }
}

async function flushWithRetry(
  environment: HookEnvironment,
  baseUrl: string,
  apiKey: string | undefined,
  attempts: number
): Promise<FlushResult> {
  let lastError: unknown;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      return await flushAudit(environment, baseUrl, apiKey, {
        timeoutMs: environment.flushTimeoutMs,
      });
    } catch (error) {
      if (error instanceof NonRetryableAuditError) throw error;
      lastError = error;
      if (attempt < attempts) {
        const delay = environment.flushBackoffMs * 2 ** (attempt - 1);
        if (delay > 0) await new Promise((resolve) => setTimeout(resolve, delay));
      }
    }
  }
  throw lastError;
}

function acquireWorkerLock(lockPath: string): boolean {
  fs.mkdirSync(path.dirname(lockPath), { recursive: true, mode: 0o700 });
  try {
    fs.mkdirSync(lockPath, { mode: 0o700 });
    return true;
  } catch (error) {
    const code = error && typeof error === 'object' && 'code' in error ? String((error as { code?: string }).code) : '';
    if (code !== 'EEXIST') return false;
    try {
      const stat = fs.statSync(lockPath);
      if (Date.now() - stat.mtimeMs > 60_000) {
        fs.rmdirSync(lockPath);
        fs.mkdirSync(lockPath, { mode: 0o700 });
        return true;
      }
    } catch {
      return false;
    }
    return false;
  }
}

function recordAsyncFailure(environment: HookEnvironment, error: unknown): void {
  const reason = error instanceof Error ? error.message : String(error);
  const conflict = error instanceof NonRetryableAuditError;
  try {
    appendAudit(
      {
        event: 'delivery',
        tool: 'reins-hook',
        agent: 'reins-hook',
        cwd: environment.cwd,
        actionDigest: 'sha256:async-delivery',
        decision: 'DELIVERY_FAILED',
        ruleId: conflict ? 'audit.delivery-conflict' : 'audit.delivery-failed',
        reason: conflict
          ? `Async delivery halted on a non-retryable conflict; no further attempts (${reason})`
          : `Async delivery failed; WAL remains buffered for the next retry (${reason})`,
        deliveryError: reason,
      },
      environment
    );
  } catch {
    // The original WAL failure remains fail-closed at its own append site.
  }
}

function writeDeliveryConflict(environment: HookEnvironment, error: NonRetryableAuditError): void {
  if (!environment.auditConflictPath) return;
  fs.mkdirSync(path.dirname(environment.auditConflictPath), { recursive: true, mode: 0o700 });
  const temporary = `${environment.auditConflictPath}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify({
    schema: 'reins.audit-delivery-conflict.v1',
    ruleId: 'audit.delivery-conflict',
    reason: error.message,
    updatedAt: new Date().toISOString(),
  }, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(temporary, environment.auditConflictPath);
}
