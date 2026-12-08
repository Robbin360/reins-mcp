import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { canonicalJson, sha256Hex } from '../policy-engine/index.js';
import { sleepSync, type HookEnvironment } from './env.js';
import { loadTrustStore, verifySignedDocument } from './trust.js';
import { hardenWindowsAcl } from './acl.js';

export const AUDIT_SCHEMA = 'reins.audit.v1';
export const GENESIS_HASH = 'GENESIS';

export class NonRetryableAuditError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'NonRetryableAuditError';
  }
}

export type AuditEvent = 'decision' | 'tool.completed' | 'delivery' | 'hook.failed';

export interface AuditCheckpoint {
  schema: 'reins.audit-checkpoint.v1';
  installationId: string;
  seq: number;
  hash: string;
  issuedAt: string;
  keyId: string;
  signature: string;
}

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
  engineEffect?: string;
  emittedEffect?: string;
  deliveryError?: string;
  outcome?: 'success' | 'failure' | 'unknown';
  outcomeDetail?: string;
  preActionDigest?: string;
  timestamp?: string;
  agent_pid?: number;
  failureContext?: Record<string, unknown>;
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

export interface LocalAuditHead {
  schema: 'reins.audit-local-head.v1';
  installationId: string;
  seq: number;
  hash: string;
  updatedAt: string;
}

/** O(1) append: validate only the current tail/HWM, never the whole WAL. */
export function appendAudit(input: AuditInput, environment: HookEnvironment): AuditRecord {
  const auditExisted = fs.existsSync(environment.auditPath);
  ensureAuditDirectory(environment, !auditExisted);
  const lock = acquireLock(`${environment.auditPath}.lock`);
  try {
    const anchor = readAuditAnchor(environment);
    const localHead = readLocalHead(environment);
    const walHasContent = fs.existsSync(environment.auditPath) && fs.statSync(environment.auditPath).size > 0;
    if (!localHead && walHasContent) {
      throw new Error('audit.local-head-missing: WAL exists but its high-water mark is absent');
    }
    const last = readLastRecord(environment.auditPath);
    if (localHead?.seq === 0) {
      if (last) throw new Error('audit.local-head-mismatch: non-empty WAL has a genesis high-water mark');
    } else if (localHead) {
      if (!last || last.seq !== localHead.seq || last.hash !== localHead.hash) {
        throw new Error(`audit.local-head-mismatch: WAL tail does not match local head seq ${localHead.seq}`);
      }
      if (last.installationId !== localHead.installationId) {
        throw new Error('audit.local-head-mismatch: installationId changed');
      }
    }
    if (anchor) {
      if (!last || last.seq < anchor.seq || (last.seq === anchor.seq && last.hash !== anchor.hash)) {
        throw new Error(`audit WAL is behind or incompatible with signed server checkpoint seq ${anchor.seq}`);
      }
      const installationId = last?.installationId ?? getInstallationId(environment);
      if (installationId !== anchor.installationId) throw new Error('audit anchor belongs to a different installation');
    }
    const installationId = last?.installationId ?? getInstallationId(environment);
    const seq = last ? last.seq + 1 : 1;
    if (environment.auditMaxEntries > 0 && seq > environment.auditMaxEntries) {
      throw new Error(`audit.buffer-full: entry limit ${environment.auditMaxEntries} reached; reconnect and flush`);
    }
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
    const line = `${JSON.stringify(record)}\n`;
    if (environment.auditMaxBytes > 0) {
      const currentBytes = fs.existsSync(environment.auditPath) ? fs.statSync(environment.auditPath).size : 0;
      if (currentBytes + Buffer.byteLength(line, 'utf8') > environment.auditMaxBytes) {
        throw new Error(`audit.buffer-full: byte limit ${environment.auditMaxBytes} reached; reconnect and flush`);
      }
    }
    const fd = fs.openSync(environment.auditPath, 'a', 0o600);
    try {
      fs.writeSync(fd, line, null, 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    try {
      fs.chmodSync(environment.auditPath, 0o600);
    } catch {
      // Windows uses explicit ACLs below.
    }
    if (!auditExisted) {
      const acl = hardenWindowsAcl([environment.auditPath]);
      if (!acl.ok) throw new Error(`could not harden audit WAL ACL: ${acl.errors.join('; ')}`);
    }
    writeLocalHead(environment, {
      schema: 'reins.audit-local-head.v1',
      installationId,
      seq,
      hash,
      updatedAt: new Date().toISOString(),
    });
    return record;
  } finally {
    releaseLock(lock);
  }
}

export function verifyAuditFile(
  filePath: string,
  anchor: AuditCheckpoint | null = null,
  localHead?: LocalAuditHead | null
): AuditVerification {
  const result: AuditVerification = { ok: true, entries: 0, lastSeq: 0, lastHash: GENESIS_HASH, errors: [] };
  if (!fs.existsSync(filePath)) {
    if (anchor && anchor.seq > 0) {
      result.ok = false;
      result.errors.push(`audit WAL is missing behind signed server checkpoint seq ${anchor.seq}`);
    }
    if (localHead && localHead.seq > 0) {
      result.ok = false;
      result.errors.push(`audit WAL is missing behind local high-water mark seq ${localHead.seq}`);
    }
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
  const recordsBySeq = new Map<number, AuditRecord>();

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
    recordsBySeq.set(record.seq, record);
    result.entries += 1;
    result.lastSeq = record.seq;
    result.lastHash = record.hash;
  }

  if (anchor && anchor.seq > 0) {
    if (result.lastSeq < anchor.seq) {
      result.ok = false;
      result.errors.push(`audit WAL head seq ${result.lastSeq} is behind signed server checkpoint seq ${anchor.seq}`);
    } else {
      const anchored = recordsBySeq.get(anchor.seq);
      if (!anchored) {
        result.ok = false;
        result.errors.push(`audit WAL does not contain signed server checkpoint seq ${anchor.seq}`);
      } else if (anchored.hash !== anchor.hash) {
        result.ok = false;
        result.errors.push(`audit WAL hash at seq ${anchor.seq} does not match the signed server checkpoint`);
      }
    }
    if (installationId && installationId !== anchor.installationId) {
      result.ok = false;
      result.errors.push('audit WAL installationId does not match the signed server checkpoint');
    }
  }

  if (localHead?.seq === 0) {
    if (result.entries !== 0 || result.lastHash !== GENESIS_HASH) {
      result.ok = false;
      result.errors.push('non-empty WAL has a genesis local high-water mark');
    }
  } else if (localHead) {
    if (result.lastSeq !== localHead.seq) {
      result.ok = false;
      result.errors.push(`audit WAL head seq ${result.lastSeq} does not match local high-water mark seq ${localHead.seq}`);
    } else if (result.lastHash !== localHead.hash) {
      result.ok = false;
      result.errors.push('audit WAL head hash does not match the local high-water mark');
    }
    if (installationId && installationId !== localHead.installationId) {
      result.ok = false;
      result.errors.push('audit WAL installationId does not match the local high-water mark');
    }
  } else if (localHead === null && result.entries > 0) {
    result.ok = false;
    result.errors.push('audit.local-head-missing: WAL exists but its high-water mark is absent');
  }

  return result;
}

export function readAuditAnchor(environment: HookEnvironment): AuditCheckpoint | null {
  const filePath = environment.auditAnchorPath ?? path.join(environment.reinsHome, 'audit', 'server-anchor.json');
  if (!fs.existsSync(filePath)) return null;
  let parsed: AuditCheckpoint;
  try {
    parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as AuditCheckpoint;
  } catch {
    throw new Error('audit server checkpoint is not valid JSON');
  }
  if (
    parsed?.schema !== 'reins.audit-checkpoint.v1' ||
    typeof parsed.installationId !== 'string' ||
    !Number.isSafeInteger(parsed.seq) || parsed.seq < 1 ||
    typeof parsed.hash !== 'string' ||
    typeof parsed.issuedAt !== 'string' || Number.isNaN(Date.parse(parsed.issuedAt))
  ) {
    throw new Error('audit server checkpoint is malformed');
  }
  if (!verifySignedDocument(parsed as unknown as Record<string, unknown>, loadTrustStore('audit', environment))) {
    throw new Error('audit server checkpoint signature is invalid');
  }
  return parsed;
}

function writeAuditAnchor(environment: HookEnvironment, checkpoint: AuditCheckpoint): void {
  const filePath = environment.auditAnchorPath ?? path.join(environment.reinsHome, 'audit', 'server-anchor.json');
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  try { fs.chmodSync(path.dirname(filePath), 0o700); } catch { /* Windows ACLs are separate. */ }
  const temporary = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify(checkpoint, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(temporary, filePath);
  const acl = hardenWindowsAcl([filePath]);
  if (!acl.ok) throw new Error(`could not harden audit anchor ACL: ${acl.errors.join('; ')}`);
}

export function hasPendingAudit(environment: HookEnvironment): boolean {
  const cursor = readCursor(environment.cursorPath);
  const localHead = readLocalHead(environment);
  if (!localHead) {
    return fs.existsSync(environment.auditPath) && fs.statSync(environment.auditPath).size > 0;
  }
  return localHead.seq > cursor.lastSeq;
}

/** Create the WAL layout once during install, never on an existing non-empty WAL. */
export function prepareAuditLayout(environment: HookEnvironment): void {
  ensureAuditDirectory(environment, true);
  if (fs.existsSync(environment.auditPath)) return;
  const fd = fs.openSync(environment.auditPath, 'w', 0o600);
  try {
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  const acl = hardenWindowsAcl([environment.auditPath]);
  if (!acl.ok) throw new Error(`could not harden audit WAL ACL: ${acl.errors.join('; ')}`);
  writeLocalHead(environment, {
    schema: 'reins.audit-local-head.v1',
    installationId: getInstallationId(environment),
    seq: 0,
    hash: GENESIS_HASH,
    updatedAt: new Date().toISOString(),
  });
}

export function readLocalHead(environment: HookEnvironment): LocalAuditHead | null {
  const filePath = environment.localHeadPath ?? path.join(environment.reinsHome, 'audit', 'local-head.json');
  if (!fs.existsSync(filePath)) return null;
  let parsed: LocalAuditHead;
  try {
    parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as LocalAuditHead;
  } catch {
    throw new Error('audit.local-head-mismatch: local high-water mark is not valid JSON');
  }
  if (
    parsed?.schema !== 'reins.audit-local-head.v1' ||
    typeof parsed.installationId !== 'string' ||
    !Number.isSafeInteger(parsed.seq) || parsed.seq < 0 ||
    typeof parsed.hash !== 'string' ||
    typeof parsed.updatedAt !== 'string'
  ) {
    throw new Error('audit.local-head-mismatch: local high-water mark is malformed');
  }
  return parsed;
}

function writeLocalHead(environment: HookEnvironment, head: LocalAuditHead): void {
  const filePath = environment.localHeadPath ?? path.join(environment.reinsHome, 'audit', 'local-head.json');
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const existed = fs.existsSync(filePath);
  const temporary = `${filePath}.${process.pid}.tmp`;
  const fd = fs.openSync(temporary, 'w', 0o600);
  try {
    fs.writeSync(fd, `${JSON.stringify(head, null, 2)}\n`, null, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(temporary, filePath);
  if (!existed) {
    const acl = hardenWindowsAcl([filePath]);
    if (!acl.ok) throw new Error(`could not harden local audit head ACL: ${acl.errors.join('; ')}`);
  }
}

export function readAuditEntries(filePath: string, limit?: number): AuditRecord[] {
  if (!fs.existsSync(filePath)) return [];
  const text = fs.readFileSync(filePath, 'utf8');
  const lines = text.split(/\r?\n/).filter((line) => line.trim() !== '');
  const selected = typeof limit === 'number' ? lines.slice(Math.max(0, lines.length - limit)) : lines;
  return selected.map((line) => JSON.parse(line) as AuditRecord);
}

export function withFinalEffects(entries: AuditRecord[]): Array<AuditRecord & { finalEffect?: string }> {
  const finalByToolUse = new Map<string, string | undefined>();
  for (const entry of entries) {
    const key = entry.toolUseId ?? `event:${entry.eventId}`;
    if (entry.event === 'decision') finalByToolUse.set(key, entry.effect);
    if (entry.event === 'delivery' && entry.emittedEffect) finalByToolUse.set(key, entry.emittedEffect);
  }
  return entries.map((entry) => ({
    ...entry,
    finalEffect: finalByToolUse.get(entry.toolUseId ?? `event:${entry.eventId}`) ?? entry.effect,
  }));
}

export function findDecisionByToolUseId(filePath: string, toolUseId: string): AuditRecord | null {
  if (!toolUseId || !fs.existsSync(filePath)) return null;
  const records = withFinalEffects(readAuditEntries(filePath));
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
  apiKey?: string,
  options: { timeoutMs?: number } = {}
): Promise<FlushResult> {
  const initial = withAuditLock(environment, () => {
    const anchor = readAuditAnchor(environment);
    const cursor = readCursor(environment.cursorPath);
    return {
      verification: verifyAuditFile(environment.auditPath, anchor, readLocalHead(environment)),
      cursor,
    };
  });
  const { verification, cursor } = initial;
  if (!verification.ok) {
    throw new Error(`refusing to flush a corrupt WAL: ${verification.errors[0]}`);
  }
  if (verification.lastSeq < cursor.lastSeq) {
    throw new Error(`local WAL seq ${verification.lastSeq} is behind the flush cursor seq ${cursor.lastSeq}`);
  }
  const initialPending = withAuditLock(environment, () =>
    readAuditEntries(environment.auditPath).filter((entry) => entry.seq > cursor.lastSeq).length
  );
  if (initialPending === 0) return { sent: 0, lastSeq: cursor.lastSeq, batches: 0 };

  let sent = 0;
  let batches = 0;
  let lastAcked = cursor.lastSeq;
  for (;;) {
    // Re-read after every batch so a long-lived worker also drains entries
    // appended while it was sending an earlier batch.
    const batch = withAuditLock(environment, () =>
      readAuditEntries(environment.auditPath).filter((entry) => entry.seq > lastAcked).slice(0, 100)
    );
    if (batch.length === 0) break;
    const response = await fetch(`${baseUrl.replace(/\/$/, '')}/v1/audit/ingest`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(apiKey ? { authorization: `Bearer ${apiKey}` } : {}),
        ...(environment.installationToken ? { 'x-reins-installation-token': environment.installationToken } : {}),
      },
      body: JSON.stringify({ entries: batch }),
      signal: AbortSignal.timeout(options.timeoutMs ?? 15_000),
    });
    if (!response.ok) {
      const detail = await response.text().catch(() => '');
      if (response.status === 409) {
        throw new NonRetryableAuditError(
          `audit ingest conflict at seq ${batch[0].seq}: ${detail || 'same installationId+seq with a different hash'}; manual resolution required`
        );
      }
      const remaining = readAuditEntries(environment.auditPath).filter((entry) => entry.seq > lastAcked).length;
      throw new Error(`audit ingest failed with HTTP ${response.status}; ${remaining} entries remain in the WAL (${detail})`);
    }
    const payload = (await response.json()) as { acceptedSeq?: unknown; lastSeq?: unknown; checkpoint?: unknown };
    const acceptedSeq = typeof payload.acceptedSeq === 'number' ? payload.acceptedSeq : typeof payload.lastSeq === 'number' ? payload.lastSeq : null;
    if (
      acceptedSeq === null ||
      acceptedSeq <= lastAcked ||
      acceptedSeq < batch[0].seq ||
      acceptedSeq > batch[batch.length - 1].seq
    ) {
      throw new Error('audit ingest did not return a valid acceptedSeq; no cursor advance');
    }
    const acknowledged = batch.find((entry) => entry.seq === acceptedSeq);
    const checkpoint = payload.checkpoint as AuditCheckpoint | undefined;
    if (
      !acknowledged ||
      !checkpoint ||
      checkpoint.schema !== 'reins.audit-checkpoint.v1' ||
      checkpoint.seq !== acceptedSeq ||
      checkpoint.hash !== acknowledged.hash ||
      checkpoint.installationId !== acknowledged.installationId ||
      !verifySignedDocument(checkpoint as unknown as Record<string, unknown>, loadTrustStore('audit', environment))
    ) {
      throw new Error('audit ingest did not return a valid signed checkpoint; no cursor advance');
    }
    withAuditLock(environment, () => {
      writeAuditAnchor(environment, checkpoint);
      writeCursor(environment.cursorPath, { lastSeq: acceptedSeq, updatedAt: new Date().toISOString() });
    });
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
  try { fs.chmodSync(path.dirname(filePath), 0o700); } catch { /* Windows ACLs are separate. */ }
  const temporary = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify(cursor, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(temporary, filePath);
  const acl = hardenWindowsAcl([filePath]);
  if (!acl.ok) throw new Error(`could not harden flush cursor ACL: ${acl.errors.join('; ')}`);
}

export const HOOK_FAILURE_FALLBACK_SCHEMA = 'reins.hook-fallback.v1';
const HOOK_FALLBACK_MAX_BYTES = 1024 * 1024;

/**
 * Record a hook execution failure. The durable record goes to the WAL; if the
 * WAL cannot be written, the same event is preserved in ~/.remand/hook-fallback.log
 * with rotation and mirrored to stderr. Returns where the record was stored.
 */
export function recordHookFailure(
  environment: HookEnvironment,
  reason: string,
  context: { ruleId?: string; failureContext?: Record<string, unknown> } = {}
): 'wal' | 'fallback' {
  const timestamp = new Date().toISOString();
  try {
    appendAudit(
      {
        event: 'hook.failed',
        tool: 'reins-hook',
        agent: 'reins-hook',
        cwd: environment.cwd,
        actionDigest: 'sha256:hook-failure',
        actionPreview: '',
        decision: 'DENY',
        effect: 'deny',
        emittedEffect: 'deny',
        ruleId: context.ruleId ?? 'hook.failed',
        reason,
        latencyMs: 0,
        timestamp,
        agent_pid: process.pid,
        failureContext: context.failureContext ?? {},
      },
      environment
    );
    return 'wal';
  } catch (error) {
    const walError = error instanceof Error ? error.message : String(error);
    writeHookFailureFallback(
      environment,
      reason,
      context,
      `WAL append failed: ${walError}`
    );
    return 'fallback';
  }
}

function writeHookFailureFallback(
  environment: HookEnvironment,
  reason: string,
  context: { ruleId?: string; failureContext?: Record<string, unknown> },
  deliveryError: string
): void {
  const line = `${JSON.stringify({
    schema: HOOK_FAILURE_FALLBACK_SCHEMA,
    event: 'hook.failed',
    reason,
    ruleId: context.ruleId ?? 'hook.failed',
    timestamp: new Date().toISOString(),
    agent_pid: process.pid,
    host: os.hostname(),
    cwd: environment.cwd,
    failureContext: context.failureContext ?? {},
    deliveryError,
  })}\n`;

  try {
    rotateFallbackLog(environment.hookFallbackLogPath);
    fs.mkdirSync(path.dirname(environment.hookFallbackLogPath), { recursive: true, mode: 0o700 });
    const fd = fs.openSync(environment.hookFallbackLogPath, 'a', 0o600);
    try {
      fs.writeSync(fd, line, null, 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    try { fs.chmodSync(environment.hookFallbackLogPath, 0o600); } catch {}
  } catch (error) {
    // Last resort when both the WAL and the fallback sink are unavailable.
    console.error(`reins-hook fallback write failed: ${error instanceof Error ? error.message : String(error)}`);
    console.error(`${line.trimEnd()}`);
  }
}

function rotateFallbackLog(filePath: string): void {
  if (!fs.existsSync(filePath)) return;
  if (fs.statSync(filePath).size < HOOK_FALLBACK_MAX_BYTES) return;
  const first = `${filePath}.1`;
  const second = `${filePath}.2`;
  if (fs.existsSync(second)) fs.rmSync(second, { force: true });
  if (fs.existsSync(first)) fs.renameSync(first, second);
  fs.renameSync(filePath, first);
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
  const acl = hardenWindowsAcl([environment.installationIdPath]);
  if (!acl.ok) throw new Error(`could not harden installation id ACL: ${acl.errors.join('; ')}`);
  return id;
}

function ensureAuditDirectory(environment: HookEnvironment, harden: boolean): void {
  const directories = [environment.reinsHome, path.dirname(environment.auditPath)];
  const missing = directories.filter((directory) => !fs.existsSync(directory));
  fs.mkdirSync(path.dirname(environment.auditPath), { recursive: true, mode: 0o700 });
  fs.mkdirSync(environment.reinsHome, { recursive: true, mode: 0o700 });
  for (const directory of directories) {
    try { fs.chmodSync(directory, 0o700); } catch { /* Windows ACLs are separate. */ }
  }
  if (harden || missing.length > 0) {
    const acl = hardenWindowsAcl(directories);
    if (!acl.ok) throw new Error(`could not harden audit directory ACLs: ${acl.errors.join('; ')}`);
  }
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

export function withAuditLock<T>(environment: HookEnvironment, fn: () => T): T {
  const lock = acquireLock(`${environment.auditPath}.lock`);
  try {
    return fn();
  } finally {
    releaseLock(lock);
  }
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
