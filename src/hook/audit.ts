import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { canonicalJson, sha256Hex } from '../policy-engine/index.js';
import { sleepSync, type HookEnvironment } from './env.js';

export const AUDIT_SCHEMA = 'reins.audit.v1';
export const GENESIS_HASH = 'GENESIS';

export type AuditEvent = 'decision' | 'tool.completed';

export interface AuditInput {
  event: AuditEvent;
  tool: string;
  toolUseId?: string;
  sessionId?: string;
  agent: string;
  cwd: string;
  actionDigest: string;
  actionPreview?: string;
  decision: string;
  effect?: string;
  ruleId?: string;
  reason?: string;
  policyVersion?: string;
  policySource?: string;
  policyHash?: string;
  latencyMs?: number;
  responseDigest?: string;
}

export interface AuditRecord extends AuditInput {
  schema: typeof AUDIT_SCHEMA;
  seq: number;
  eventId: string;
  ts: string;
  installationId: string;
  host: string;
  pid: number;
  prevHash: string;
  hash: string;
}

export interface AuditVerification {
  ok: boolean;
  entries: number;
  lastSeq: number;
  lastHash: string;
  errors: string[];
}

export function appendAudit(input: AuditInput, environment: HookEnvironment): AuditRecord {
  ensureAuditDirectory(environment);
  const lock = acquireLock(`${environment.auditPath}.lock`);
  try {
    const last = readLastRecord(environment.auditPath);
    // Reuse the chain's installation id if the side file was lost, so deleting
    // the id file cannot silently fork the installation identity.
    const installationId = last?.installationId ?? getInstallationId(environment);
    const seq = last ? last.seq + 1 : 1;
    const prevHash = last ? last.hash : GENESIS_HASH;
    const body: Omit<AuditRecord, 'hash'> = {
      schema: AUDIT_SCHEMA,
      seq,
      eventId: randomUUID(),
      ts: new Date().toISOString(),
      installationId,
      host: os.hostname(),
      pid: process.pid,
      ...input,
      prevHash,
    };
    const hash = `sha256:${sha256Hex(`${prevHash}\n${canonicalJson(body)}`)}`;
    const record: AuditRecord = { ...body, hash };
    const fd = fs.openSync(environment.auditPath, 'a', 0o600);
    try {
      fs.writeSync(fd, `${JSON.stringify(record)}\n`, null, 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    try {
      fs.chmodSync(environment.auditPath, 0o600);
    } catch {
      // Windows does not expose POSIX modes.
    }
    return record;
  } finally {
    releaseLock(lock);
  }
}

export function verifyAuditFile(filePath: string): AuditVerification {
  const result: AuditVerification = { ok: true, entries: 0, lastSeq: 0, lastHash: GENESIS_HASH, errors: [] };
  if (!fs.existsSync(filePath)) {
    // A missing WAL is indistinguishable from a never-used install. Deletion
    // detection requires an external anchor, which is a later-phase feature.
    return result;
  }
  const text = fs.readFileSync(filePath, 'utf8');
  if (text.length > 0 && !text.endsWith('\n')) {
    result.errors.push('audit WAL does not end with a newline (truncated write)');
    result.ok = false;
  }
  const lines = text.split(/\r?\n/);
  let previousHash = GENESIS_HASH;
  let expectedSeq = 1;
  let installationId: string | null = null;

  for (let index = 0; index < lines.length; index++) {
    const line = lines[index];
    if (line.trim() === '') continue;
    const lineNumber = index + 1;
    let record: AuditRecord;
    try {
      record = JSON.parse(line) as AuditRecord;
    } catch {
      result.errors.push(`line ${lineNumber}: invalid JSON`);
      result.ok = false;
      continue;
    }
    if (!record || record.schema !== AUDIT_SCHEMA) {
      result.errors.push(`line ${lineNumber}: unsupported schema`);
      result.ok = false;
      continue;
    }
    if (record.seq !== expectedSeq) {
      result.errors.push(`line ${lineNumber}: expected seq ${expectedSeq}, got ${record.seq}`);
      result.ok = false;
    }
    if (record.prevHash !== previousHash) {
      result.errors.push(`line ${lineNumber}: prevHash does not match previous record`);
      result.ok = false;
    }
    const body = { ...record } as Record<string, unknown>;
    delete body.hash;
    const expected = `sha256:${sha256Hex(`${record.prevHash}\n${canonicalJson(body)}`)}`;
    if (record.hash !== expected) {
      result.errors.push(`line ${lineNumber}: record hash mismatch`);
      result.ok = false;
    }
    if (installationId === null) installationId = record.installationId;
    else if (record.installationId !== installationId) {
      result.errors.push(`line ${lineNumber}: installationId changed mid-chain`);
      result.ok = false;
    }
    previousHash = record.hash;
    expectedSeq = record.seq + 1;
    result.entries += 1;
    result.lastSeq = record.seq;
    result.lastHash = record.hash;
  }

  return result;
}

export function readAuditEntries(filePath: string, limit?: number): AuditRecord[] {
  if (!fs.existsSync(filePath)) return [];
  const text = fs.readFileSync(filePath, 'utf8');
  const lines = text.split(/\r?\n/).filter((line) => line.trim() !== '');
  const selected = typeof limit === 'number' ? lines.slice(Math.max(0, lines.length - limit)) : lines;
  return selected.map((line) => JSON.parse(line) as AuditRecord);
}

export function findDecisionByToolUseId(filePath: string, toolUseId: string): AuditRecord | null {
  if (!toolUseId || !fs.existsSync(filePath)) return null;
  const records = readAuditEntries(filePath);
  for (let index = records.length - 1; index >= 0; index--) {
    const record = records[index];
    if (record.event === 'decision' && record.toolUseId === toolUseId) return record;
  }
  return null;
}

export interface FlushResult {
  sent: number;
  lastSeq: number;
  batches: number;
}

/**
 * Send WAL entries to the control plane. The WAL is append-only and is never
 * truncated or deleted here. The cursor advances only to the sequence the
 * server explicitly acknowledges, so partial acceptance cannot lose audit data.
 */
export async function flushAudit(
  environment: HookEnvironment,
  baseUrl: string,
  apiKey?: string
): Promise<FlushResult> {
  const verification = verifyAuditFile(environment.auditPath);
  if (!verification.ok) {
    throw new Error(`refusing to flush a corrupt WAL: ${verification.errors[0]}`);
  }
  const cursor = readCursor(environment.cursorPath);
  const allEntries = readAuditEntries(environment.auditPath).filter((entry) => entry.seq > cursor.lastSeq);
  if (allEntries.length === 0) return { sent: 0, lastSeq: cursor.lastSeq, batches: 0 };

  let sent = 0;
  let batches = 0;
  let lastAcked = cursor.lastSeq;
  for (;;) {
    const batch = allEntries.filter((entry) => entry.seq > lastAcked).slice(0, 100);
    if (batch.length === 0) break;
    const response = await fetch(`${baseUrl.replace(/\/$/, '')}/v1/audit/ingest`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(apiKey ? { authorization: `Bearer ${apiKey}` } : {}),
      },
      body: JSON.stringify({ entries: batch }),
      signal: AbortSignal.timeout(15_000),
    });
    if (!response.ok) {
      throw new Error(`audit ingest failed with HTTP ${response.status}; ${allEntries.length - sent} entries remain in the WAL`);
    }
    const payload = (await response.json()) as { acceptedSeq?: unknown; lastSeq?: unknown };
    const acceptedSeq = typeof payload.acceptedSeq === 'number' ? payload.acceptedSeq : typeof payload.lastSeq === 'number' ? payload.lastSeq : null;
    if (
      acceptedSeq === null ||
      acceptedSeq <= lastAcked ||
      acceptedSeq < batch[0].seq ||
      acceptedSeq > batch[batch.length - 1].seq
    ) {
      throw new Error('audit ingest did not return a valid acceptedSeq; no cursor advance');
    }
    writeCursor(environment.cursorPath, { lastSeq: acceptedSeq, updatedAt: new Date().toISOString() });
    sent += batch.filter((entry) => entry.seq <= acceptedSeq).length;
    lastAcked = acceptedSeq;
    batches += 1;
  }
  return { sent, lastSeq: lastAcked, batches };
}

interface FlushCursor {
  lastSeq: number;
  updatedAt?: string;
}

function readCursor(filePath: string): FlushCursor {
  if (!fs.existsSync(filePath)) return { lastSeq: 0 };
  const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as Partial<FlushCursor>;
  if (typeof parsed.lastSeq !== 'number' || !Number.isFinite(parsed.lastSeq) || parsed.lastSeq < 0) {
    throw new Error('flush cursor is corrupt; refusing to send audit entries');
  }
  return { lastSeq: parsed.lastSeq, updatedAt: parsed.updatedAt };
}

function writeCursor(filePath: string, cursor: FlushCursor): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const temporary = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify(cursor, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(temporary, filePath);
}

export function getInstallationId(environment: HookEnvironment): string {
  let existing: string | undefined;
  try {
    existing = fs.readFileSync(environment.installationIdPath, 'utf8').trim();
  } catch (error) {
    const code = error && typeof error === 'object' && 'code' in error ? String((error as { code?: string }).code) : 'unknown';
    if (code !== 'ENOENT') throw new Error(`cannot read installation id (${code})`);
  }
  if (existing !== undefined) {
    if (/^[a-f0-9-]{16,64}$/i.test(existing)) return existing;
    throw new Error('installation id is corrupt; refusing to rotate it silently');
  }
  fs.mkdirSync(environment.reinsHome, { recursive: true, mode: 0o700 });
  const id = randomUUID();
  const temporary = `${environment.installationIdPath}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${id}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(temporary, environment.installationIdPath);
  return id;
}

function ensureAuditDirectory(environment: HookEnvironment): void {
  fs.mkdirSync(path.dirname(environment.auditPath), { recursive: true, mode: 0o700 });
  fs.mkdirSync(environment.reinsHome, { recursive: true, mode: 0o700 });
}

function readLastRecord(filePath: string): AuditRecord | null {
  if (!fs.existsSync(filePath)) return null;
  const stat = fs.statSync(filePath);
  if (stat.size === 0) return null;
  const start = Math.max(0, stat.size - 256 * 1024);
  const length = stat.size - start;
  const buffer = Buffer.allocUnsafe(length);
  const fd = fs.openSync(filePath, 'r');
  try {
    fs.readSync(fd, buffer, 0, length, start);
  } finally {
    fs.closeSync(fd);
  }
  if (buffer[buffer.length - 1] !== 0x0a) {
    throw new Error('audit WAL is truncated; refusing to append a broken chain');
  }
  const lines = buffer.toString('utf8').split(/\r?\n/).filter((line) => line.trim() !== '');
  const lastLine = lines[lines.length - 1];
  if (!lastLine) throw new Error('audit WAL has no readable tail');
  let record: AuditRecord;
  try {
    record = JSON.parse(lastLine) as AuditRecord;
  } catch {
    throw new Error('audit WAL tail is not valid JSON');
  }
  if (!record || record.schema !== AUDIT_SCHEMA || typeof record.seq !== 'number' || typeof record.hash !== 'string' || typeof record.prevHash !== 'string') {
    throw new Error('audit WAL tail is malformed');
  }
  const body = { ...record } as Record<string, unknown>;
  delete body.hash;
  const expected = `sha256:${sha256Hex(`${record.prevHash}\n${canonicalJson(body)}`)}`;
  if (record.hash !== expected) throw new Error('audit WAL tail hash mismatch');
  return record;
}

interface LockHandle {
  path: string;
}

function acquireLock(lockPath: string): LockHandle {
  fs.mkdirSync(path.dirname(lockPath), { recursive: true, mode: 0o700 });
  const deadline = Date.now() + 500;
  for (;;) {
    try {
      fs.mkdirSync(lockPath, { mode: 0o700 });
      return { path: lockPath };
    } catch (error) {
      const code = error && typeof error === 'object' && 'code' in error ? String((error as { code?: string }).code) : '';
      if (code !== 'EEXIST') throw error;
      try {
        const stat = fs.statSync(lockPath);
        if (Date.now() - stat.mtimeMs > 5000) {
          fs.rmdirSync(lockPath);
          continue;
        }
      } catch {
        continue;
      }
      if (Date.now() > deadline) throw new Error('audit WAL is locked by another process');
      sleepSync(2);
    }
  }
}

function releaseLock(lock: LockHandle): void {
  try {
    fs.rmdirSync(lock.path);
  } catch {
    // The lock may have been reclaimed as stale; do not mask the audit result.
  }
}
