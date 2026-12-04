// GENERATED from reins-platform/packages/policy-engine/src/types.ts
// Do not edit here. Run: npm run sync:policy-engine

export type Effect = 'allow' | 'deny' | 'ask';
export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type ToolKind = 'shell' | 'file.read' | 'file.write' | 'mcp' | 'network' | 'other';

export interface AgentIdentity {
  id: string;
  provider: 'claude-code' | 'codex' | 'cursor' | 'openclaw' | 'generic' | string;
  version?: string;
}

export interface ActionEnvelope {
  schema: 'reins.action.v1';
  eventId: string;
  ts: string;
  agent: AgentIdentity;
  session: {
    id?: string;
    parentId?: string;
  };
  tool: {
    name: string;
    kind: ToolKind;
    useId?: string;
  };
  action: {
    verb: string;
    command?: string;
    path?: string;
    cwd?: string;
    args?: Record<string, unknown>;
  };
  hints?: {
    production?: boolean;
    sensitivity?: 'public' | 'internal' | 'confidential' | 'restricted';
  };
}

export interface PolicyRuleMatch {
  toolKinds?: ToolKind[];
  toolNames?: string[];
  commandPattern?: string;
  mcpServers?: string[];
  mcpTools?: string[];
  pathPrefixes?: string[];
  pathBasenames?: string[];
  outsideWorkspace?: boolean;
}

export interface PolicyRule {
  id: string;
  description: string;
  effect: Effect;
  severity?: Severity;
  match?: PolicyRuleMatch;
}

export interface PolicyWorkspace {
  writeOutside: Effect;
  protectedPaths: string[];
}

export interface PolicySnapshotBase {
  version: string;
  tenantId: string;
  issuedAt: string;
  defaultEffect: Effect;
  workspace: PolicyWorkspace;
  rules: PolicyRule[];
  hash: string;
}

/** Legacy local policy. Unsigned v1 snapshots are accepted only in non-strict mode. */
export interface PolicySnapshotV1 extends PolicySnapshotBase {
  schema: 'reins.policy.v1';
  expiresAt?: string;
}

/** Signed control-plane policy with anti-rollback metadata. */
export interface PolicySnapshotV2 extends PolicySnapshotBase {
  schema: 'reins.policy.v2';
  policyId: string;
  sequence: number;
  notBefore: string;
  expiresAt: string;
  keyId: string;
  signature: string;
}

export type PolicySnapshot = PolicySnapshotV1 | PolicySnapshotV2;

export interface PolicyLoadResult {
  snapshot: PolicySnapshot | null;
  source: 'snapshot' | 'builtin';
  valid: boolean;
  reason?: string;
  issues: string[];
  hash?: string;
}

export interface PolicyFinding {
  ruleId: string;
  effect: Effect;
  severity: Severity;
  reason: string;
  builtin: boolean;
}

export interface Decision {
  effect: Effect;
  ruleId: string;
  reason: string;
  severity: Severity;
  policyVersion: string;
  policySource: 'snapshot' | 'builtin';
  policyHash?: string;
  findings: PolicyFinding[];
}

export interface EvaluationContext {
  cwd: string;
  homeDir: string;
  platform?: NodeJS.Platform | string;
  env?: NodeJS.ProcessEnv;
  protectedStatePaths?: string[];
  strictPolicy?: boolean;
  strictAllowlist?: boolean;
  now?: Date;
}
