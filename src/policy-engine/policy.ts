// GENERATED from reins-platform/packages/policy-engine/src/policy.ts
// Do not edit here. Run: npm run sync:policy-engine

import { readFileSync } from 'node:fs';
import { hashPolicyDocument } from './canonical.js';
import type { Effect, PolicyLoadResult, PolicyRule, PolicySnapshot, Severity } from './types.js';

const EFFECTS = new Set<Effect>(['allow', 'deny', 'ask']);
const SEVERITIES = new Set<Severity>(['low', 'medium', 'high', 'critical']);

export const POLICY_SCHEMA = 'reins.policy.v1';

export interface BaselineOptions {
  version?: string;
  tenantId?: string;
  issuedAt?: string;
  expiresAt?: string;
  protectedPaths?: string[];
  rules?: PolicyRule[];
}

export function createBaselinePolicy(options: BaselineOptions = {}): PolicySnapshot {
  const document: Omit<PolicySnapshot, 'hash'> = {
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

export function finalizePolicy(document: Omit<PolicySnapshot, 'hash'>): PolicySnapshot {
  return {
    ...document,
    hash: hashPolicyDocument(document as unknown as Record<string, unknown>),
  };
}

export interface PolicyValidation {
  snapshot: PolicySnapshot | null;
  issues: string[];
}

export function validatePolicy(raw: unknown, now = new Date()): PolicyValidation {
  const issues: string[] = [];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { snapshot: null, issues: ['policy must be a JSON object'] };
  }
  const record = raw as Record<string, unknown>;
  if (record.schema !== POLICY_SCHEMA) issues.push(`schema must be ${POLICY_SCHEMA}`);
  if (typeof record.version !== 'string' || record.version.trim() === '') issues.push('version must be a non-empty string');
  if (typeof record.tenantId !== 'string' || record.tenantId.trim() === '') issues.push('tenantId must be a non-empty string');
  if (typeof record.issuedAt !== 'string' || Number.isNaN(Date.parse(record.issuedAt))) issues.push('issuedAt must be an ISO timestamp');
  if (record.expiresAt !== undefined) {
    if (typeof record.expiresAt !== 'string' || Number.isNaN(Date.parse(record.expiresAt))) {
      issues.push('expiresAt must be an ISO timestamp');
    } else if (Date.parse(record.expiresAt) <= now.getTime()) {
      issues.push('policy snapshot has expired');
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
    const expected = hashPolicyDocument(record);
    if (expected.toLowerCase() !== record.hash.toLowerCase()) issues.push('hash does not match policy contents');
  }

  if (issues.length > 0) return { snapshot: null, issues };
  return { snapshot: raw as unknown as PolicySnapshot, issues: [] };
}

export function loadPolicyFile(filePath: string, now = new Date()): PolicyLoadResult {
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
  const validation = validatePolicy(parsed, now);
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
