// GENERATED from reins-platform/packages/policy-engine/src/policy.ts
// Do not edit here. Run: npm run sync:policy-engine

import { readFileSync } from 'node:fs';
import { hashPolicyDocument, hashPolicyV2Document, policyV2SigningPayload } from './canonical.js';
import { signCanonicalJson, TrustStore, type Ed25519PrivateKey } from './signatures.js';
import type {
  Effect,
  PolicyLoadResult,
  PolicyRule,
  PolicySnapshot,
  PolicySnapshotV1,
  PolicySnapshotV2,
  Severity,
} from './types.js';

const EFFECTS = new Set<Effect>(['allow', 'deny', 'ask']);
const SEVERITIES = new Set<Severity>(['low', 'medium', 'high', 'critical']);
const MAX_POLICY_TTL_MS = 24 * 60 * 60 * 1000;
const POLICY_CLOCK_SKEW_MS = 5 * 60 * 1000;

export const POLICY_SCHEMA_V1 = 'reins.policy.v1';
export const POLICY_SCHEMA = POLICY_SCHEMA_V1;
export const POLICY_SCHEMA_V2 = 'reins.policy.v2';

export interface BaselineOptions {
  version?: string;
  tenantId?: string;
  issuedAt?: string;
  expiresAt?: string;
  protectedPaths?: string[];
  rules?: PolicyRule[];
}

export function createBaselinePolicy(options: BaselineOptions = {}): PolicySnapshotV1 {
  const document: Omit<PolicySnapshotV1, 'hash'> = {
    schema: POLICY_SCHEMA,
    version: options.version ?? '0.5.0-builtin',
    tenantId: options.tenantId ?? 'local',
    issuedAt: options.issuedAt ?? new Date().toISOString(),
    ...(options.expiresAt ? { expiresAt: options.expiresAt } : {}),
    defaultEffect: 'allow',
    workspace: {
      writeOutside: 'deny',
      protectedPaths: [...(options.protectedPaths ?? [])],
    },
    rules: [
      {
        id: 'mcp.filesystem.write',
        description: 'Filesystem MCP write/delete tools are blocked by default',
        effect: 'deny',
        severity: 'high',
        match: {
          mcpServers: ['filesystem'],
          mcpTools: ['write_file', 'edit_file', 'move_file', 'create_directory', 'delete_file', 'remove_file'],
        },
      },
      {
        id: 'mcp.shell',
        description: 'Shell MCP servers are blocked by default',
        effect: 'deny',
        severity: 'critical',
        match: {
          mcpServers: ['shell', 'bash', 'exec', 'terminal', 'command'],
        },
      },
      {
        id: 'mcp.unknown-destructive',
        description: 'Unknown MCP destructive verbs require human approval',
        effect: 'ask',
        severity: 'high',
        match: {
          mcpTools: ['*delete*', '*remove*', '*write*', '*exec*', '*deploy*', '*drop*'],
        },
      },
      ...(options.rules ?? []),
    ],
  };
  return {
    ...document,
    hash: hashPolicyDocument(document as unknown as Record<string, unknown>),
  };
}

export function finalizePolicy(document: Omit<PolicySnapshotV1, 'hash'>): PolicySnapshotV1 {
  return {
    ...document,
    hash: hashPolicyDocument(document as unknown as Record<string, unknown>),
  };
}

export type PolicyV2SigningInput = Omit<PolicySnapshotV2, 'hash' | 'signature'> &
  Partial<Pick<PolicySnapshotV2, 'hash' | 'signature'>>;

/** Hash and sign a v2 policy over the identical canonical payload. */
export function signPolicyV2(document: PolicyV2SigningInput, privateKey: Ed25519PrivateKey): PolicySnapshotV2 {
  const payload = policyV2SigningPayload(document as unknown as Record<string, unknown>);
  return {
    ...(payload as unknown as Omit<PolicySnapshotV2, 'hash' | 'signature'>),
    hash: hashPolicyV2Document(payload),
    signature: signCanonicalJson(payload, privateKey),
  };
}

export interface PreviousPolicyState {
  sequence: number;
  hash: string;
  policyId: string;
  tenantId: string;
  keyId: string;
}

export interface PolicyValidationOptions {
  strict?: boolean;
  trustStore?: TrustStore;
  previous?: PreviousPolicyState;
}

export interface PolicyValidation {
  snapshot: PolicySnapshot | null;
  issues: string[];
}

function parseTimestamp(value: unknown): number | null {
  if (typeof value !== 'string') return null;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? null : parsed;
}

export function validatePolicy(
  raw: unknown,
  now = new Date(),
  options: PolicyValidationOptions = {}
): PolicyValidation {
  const issues: string[] = [];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { snapshot: null, issues: ['policy must be a JSON object'] };
  }
  const record = raw as Record<string, unknown>;
  const isV1 = record.schema === POLICY_SCHEMA_V1;
  const isV2 = record.schema === POLICY_SCHEMA_V2;
  const nowMs = now.getTime();
  if (!isV1 && !isV2) issues.push(`schema must be ${POLICY_SCHEMA}`);
  if (isV1 && options.strict) {
    issues.push(`${POLICY_SCHEMA_V1} is not allowed in strict mode; use ${POLICY_SCHEMA_V2}`);
  }
  if (typeof record.version !== 'string' || record.version.trim() === '') issues.push('version must be a non-empty string');
  if (typeof record.tenantId !== 'string' || record.tenantId.trim() === '') issues.push('tenantId must be a non-empty string');

  const issuedAtMs = parseTimestamp(record.issuedAt);
  if (issuedAtMs === null) issues.push('issuedAt must be an ISO timestamp');
  else if (isV2 && issuedAtMs > nowMs + POLICY_CLOCK_SKEW_MS) issues.push('issuedAt is more than 5 minutes in the future');

  const expiresAtMs = parseTimestamp(record.expiresAt);
  if (isV2 && record.expiresAt === undefined) issues.push('expiresAt is required for reins.policy.v2');
  if (record.expiresAt !== undefined) {
    if (expiresAtMs === null) {
      issues.push('expiresAt must be an ISO timestamp');
    } else if (expiresAtMs <= nowMs) {
      issues.push('policy snapshot has expired');
    }
  }

  if (isV2) {
    if (typeof record.policyId !== 'string' || record.policyId.trim() === '') {
      issues.push('policyId must be a non-empty string');
    }
    if (typeof record.sequence !== 'number' || !Number.isSafeInteger(record.sequence) || record.sequence <= 0) {
      issues.push('sequence must be a positive safe integer');
    }
    if (typeof record.keyId !== 'string' || record.keyId.trim() === '') issues.push('keyId must be a non-empty string');
    const notBeforeMs = parseTimestamp(record.notBefore);
    if (notBeforeMs === null) {
      issues.push('notBefore must be an ISO timestamp');
    } else {
      if (notBeforeMs > nowMs + POLICY_CLOCK_SKEW_MS) {
        issues.push('policy snapshot is not yet valid (notBefore is more than 5 minutes in the future)');
      }
      if (expiresAtMs !== null && notBeforeMs >= expiresAtMs) issues.push('notBefore must be before expiresAt');
    }
    if (issuedAtMs !== null && expiresAtMs !== null) {
      const ttlMs = expiresAtMs - issuedAtMs;
      if (ttlMs <= 0) issues.push('policy TTL must be greater than zero');
      if (ttlMs > MAX_POLICY_TTL_MS) issues.push('policy TTL must not exceed 24 hours');
    }
  }

  if (typeof record.defaultEffect !== 'string' || !EFFECTS.has(record.defaultEffect as Effect)) {
    issues.push('defaultEffect must be allow, deny, or ask');
  }

  const workspace = record.workspace as Record<string, unknown> | undefined;
  if (!workspace || typeof workspace !== 'object' || Array.isArray(workspace)) {
    issues.push('workspace must be an object');
  } else {
    if (typeof workspace.writeOutside !== 'string' || !EFFECTS.has(workspace.writeOutside as Effect)) {
      issues.push('workspace.writeOutside must be allow, deny, or ask');
    }
    if (!Array.isArray(workspace.protectedPaths) || workspace.protectedPaths.some((p) => typeof p !== 'string')) {
      issues.push('workspace.protectedPaths must be an array of strings');
    }
  }

  if (!Array.isArray(record.rules)) {
    issues.push('rules must be an array');
  } else {
    const ids = new Set<string>();
    for (const [index, rule] of record.rules.entries()) {
      const prefix = `rules[${index}]`;
      if (!rule || typeof rule !== 'object' || Array.isArray(rule)) {
        issues.push(`${prefix} must be an object`);
        continue;
      }
      const r = rule as Record<string, unknown>;
      if (typeof r.id !== 'string' || r.id.trim() === '') issues.push(`${prefix}.id must be a non-empty string`);
      else if (ids.has(r.id)) issues.push(`${prefix}.id duplicates ${r.id}`);
      else ids.add(r.id);
      if (typeof r.description !== 'string' || r.description.trim() === '') issues.push(`${prefix}.description must be a non-empty string`);
      if (typeof r.effect !== 'string' || !EFFECTS.has(r.effect as Effect)) issues.push(`${prefix}.effect must be allow, deny, or ask`);
      if (r.severity !== undefined && (typeof r.severity !== 'string' || !SEVERITIES.has(r.severity as Severity))) {
        issues.push(`${prefix}.severity must be low, medium, high, or critical`);
      }
      if (r.match === undefined) continue;
      if (!r.match || typeof r.match !== 'object' || Array.isArray(r.match)) {
        issues.push(`${prefix}.match must be an object`);
        continue;
      }
      const match = r.match as Record<string, unknown>;
      for (const key of ['toolKinds', 'toolNames', 'mcpServers', 'mcpTools', 'pathPrefixes', 'pathBasenames']) {
        if (match[key] !== undefined && (!Array.isArray(match[key]) || (match[key] as unknown[]).some((v) => typeof v !== 'string'))) {
          issues.push(`${prefix}.match.${key} must be an array of strings`);
        }
      }
      if (match.outsideWorkspace !== undefined && typeof match.outsideWorkspace !== 'boolean') {
        issues.push(`${prefix}.match.outsideWorkspace must be a boolean`);
      }
      if (match.commandPattern !== undefined) {
        if (typeof match.commandPattern !== 'string') {
          issues.push(`${prefix}.match.commandPattern must be a string`);
        } else {
          try {
            new RegExp(match.commandPattern, 'i');
          } catch {
            issues.push(`${prefix}.match.commandPattern is not a valid regular expression`);
          }
        }
      }
    }
  }

  if (typeof record.hash !== 'string' || !/^sha256:[a-f0-9]{64}$/i.test(record.hash)) {
    issues.push('hash must be sha256:<64 hex characters>');
  } else {
    const expected = isV2 ? hashPolicyV2Document(record) : hashPolicyDocument(record);
    if (expected.toLowerCase() !== record.hash.toLowerCase()) issues.push('hash does not match policy contents');
  }

  if (isV2) {
    const keyId = typeof record.keyId === 'string' ? record.keyId : '';
    if (typeof record.signature !== 'string' || record.signature.length === 0) {
      issues.push('signature must be a base64 Ed25519 signature');
    } else if (!options.trustStore) {
      issues.push('a caller-supplied trustStore is required to validate reins.policy.v2');
    } else if (!options.trustStore.has(keyId)) {
      issues.push(`unknown policy signing key: ${keyId}`);
    } else if (!options.trustStore.verify(policyV2SigningPayload(record), keyId, record.signature)) {
      issues.push('signature does not match policy contents or trusted key');
    }

    const previous = options.previous;
    if (
      previous &&
      typeof record.sequence === 'number' &&
      Number.isSafeInteger(record.sequence)
    ) {
      if (record.sequence < previous.sequence) issues.push('policy sequence rollback detected');
      if (record.sequence <= previous.sequence) {
        const rotated =
          record.policyId !== previous.policyId ||
          record.tenantId !== previous.tenantId ||
          record.keyId !== previous.keyId;
        if (rotated) issues.push('policyId, tenantId, or keyId rotation requires a greater sequence');
      }
      if (
        record.sequence === previous.sequence &&
        typeof record.hash === 'string' &&
        record.hash.toLowerCase() !== previous.hash.toLowerCase()
      ) {
        issues.push('same policy sequence cannot reference a different hash');
      }
    }
  }

  if (issues.length > 0) return { snapshot: null, issues };
  return { snapshot: raw as unknown as PolicySnapshot, issues: [] };
}

export function loadPolicyFile(
  filePath: string,
  now = new Date(),
  options: PolicyValidationOptions = {}
): PolicyLoadResult {
  let raw: string;
  try {
    raw = readFileSync(filePath, 'utf8');
  } catch (error) {
    const code = error && typeof error === 'object' && 'code' in error ? String((error as { code?: string }).code) : 'unknown';
    return {
      snapshot: null,
      source: 'builtin',
      valid: false,
      reason: code === 'ENOENT' ? 'policy snapshot not found' : `cannot read policy snapshot (${code})`,
      issues: [],
    };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { snapshot: null, source: 'builtin', valid: false, reason: 'policy snapshot is not valid JSON', issues: [] };
  }
  const validation = validatePolicy(parsed, now, options);
  if (!validation.snapshot) {
    return {
      snapshot: null,
      source: 'builtin',
      valid: false,
      reason: validation.issues[0] ?? 'invalid policy snapshot',
      issues: validation.issues,
    };
  }
  return {
    snapshot: validation.snapshot,
    source: 'snapshot',
    valid: true,
    issues: [],
    hash: validation.snapshot.hash,
  };
}

export function serializePolicy(policy: PolicySnapshot): string {
  return `${JSON.stringify(policy, null, 2)}\n`;
}
