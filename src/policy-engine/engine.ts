// GENERATED from reins-platform/packages/policy-engine/src/engine.ts
// Do not edit here. Run: npm run sync:policy-engine

import path from 'node:path';
import type {
  ActionEnvelope,
  Decision,
  Effect,
  EvaluationContext,
  PolicyFinding,
  PolicyRule,
  PolicySnapshot,
  Severity,
} from './types.js';
import { isInsidePath, isSecretPath, isSystemPath, normalizePath, protectedStatePath, resolveActionPath, samePath, defaultProtectedPaths } from './paths.js';
import { analyzeShell, evaluateShellAllowlist } from './shell.js';

const EFFECT_RANK: Record<Effect, number> = { allow: 1, ask: 2, deny: 3 };
const SEVERITY_RANK: Record<Severity, number> = { low: 1, medium: 2, high: 3, critical: 4 };

const MCP_SHELL_SERVERS = new Set(['shell', 'bash', 'exec', 'terminal', 'command', 'powershell']);
const MCP_WRITE_TOOLS = new Set(['write_file', 'edit_file', 'move_file', 'create_directory', 'delete_file', 'remove_file', 'apply_patch']);
const DESTRUCTIVE_MCP_VERBS = /(?:^|[_-])(?:delete|remove|drop|destroy|terminate|deploy|exec|write|move|truncate|wipe)(?:$|[_-])/i;

export interface EvaluateOptions {
  strictPolicy?: boolean;
  strictAllowlist?: boolean;
  now?: Date;
}

export function evaluateAction(
  envelope: ActionEnvelope,
  policy: { snapshot: PolicySnapshot | null; valid: boolean; source: 'snapshot' | 'builtin'; reason?: string },
  ctx: EvaluationContext,
  options: EvaluateOptions = {}
): Decision {
  const strict = Boolean(
    options.strictPolicy ||
    ctx.strictPolicy ||
    envelope.hints?.production ||
    envelope.hints?.sensitivity === 'confidential' ||
    envelope.hints?.sensitivity === 'restricted'
  );
  const findings: PolicyFinding[] = [];

  const invalidPolicyFinding: PolicyFinding | null = policy.valid
    ? null
    : {
        ruleId: 'policy.unavailable',
        effect: strict ? 'deny' : 'allow',
        severity: strict ? 'critical' : 'low',
        reason: strict
          ? `Fail-closed: ${policy.reason ?? 'no valid policy snapshot'}`
          : `No valid policy snapshot (${policy.reason ?? 'not found'}); built-in guards are still active`,
        builtin: true,
      };

  if (invalidPolicyFinding && strict) findings.push(invalidPolicyFinding);

  findings.push(...evaluateBuiltins(envelope, policy.snapshot, ctx));

  if (policy.snapshot) {
    for (const rule of policy.snapshot.rules) {
      let matches = false;
      try {
        matches = ruleMatches(rule, envelope, ctx);
      } catch (error) {
        findings.push({
          ruleId: 'policy.invalid-rule',
          effect: 'deny',
          severity: 'critical',
          reason: `Policy rule ${rule.id} could not be evaluated: ${message(error)}`,
          builtin: false,
        });
        continue;
      }
      if (matches) {
        findings.push({
          ruleId: rule.id,
          effect: rule.effect,
          severity: rule.severity ?? (rule.effect === 'deny' ? 'high' : 'medium'),
          reason: rule.description,
          builtin: false,
        });
      }
    }
  }

  const winner = chooseFinding(findings);
  const policyVersion = policy.snapshot
    ? `${policy.snapshot.version}#${policy.snapshot.hash.slice('sha256:'.length, 'sha256:'.length + 12)}`
    : '0.5.0-builtin';
  const policySource: 'snapshot' | 'builtin' = policy.snapshot ? 'snapshot' : 'builtin';
  const policyHash = policy.snapshot?.hash;

  if (winner) {
    return {
      effect: winner.effect,
      ruleId: winner.ruleId,
      reason: winner.reason,
      severity: winner.severity,
      policyVersion,
      policySource,
      policyHash,
      findings,
    };
  }

  if (!policy.valid && invalidPolicyFinding) {
    return {
      effect: invalidPolicyFinding.effect,
      ruleId: invalidPolicyFinding.ruleId,
      reason: invalidPolicyFinding.reason,
      severity: invalidPolicyFinding.severity,
      policyVersion,
      policySource,
      policyHash,
      findings,
    };
  }

  const defaultEffect = policy.snapshot?.defaultEffect ?? 'allow';
  if ((options.strictAllowlist || ctx.strictAllowlist) && defaultEffect === 'allow') {
    const allowlist = evaluateStrictAllowlist(envelope, ctx);
    if (allowlist.effect !== 'allow') {
      return {
        effect: allowlist.effect,
        ruleId: allowlist.ruleId,
        reason: allowlist.reason,
        severity: allowlist.severity,
        policyVersion,
        policySource,
        policyHash,
        findings: [...findings, allowlist],
      };
    }
  }
  const defaultFinding: PolicyFinding = {
    ruleId:
      defaultEffect === 'allow'
        ? 'default.allow'
        : defaultEffect === 'deny'
          ? 'default.deny'
          : 'default.ask',
    effect: defaultEffect,
    severity: defaultEffect === 'allow' ? 'low' : defaultEffect === 'deny' ? 'high' : 'medium',
    reason:
      defaultEffect === 'allow'
        ? 'No policy matched; default effect is allow'
        : defaultEffect === 'deny'
          ? 'No policy matched; default effect is deny'
          : 'No policy matched; default effect requires review',
    builtin: false,
  };

  return {
    effect: defaultFinding.effect,
    ruleId: defaultFinding.ruleId,
    reason: defaultFinding.reason,
    severity: defaultFinding.severity,
    policyVersion,
    policySource,
    policyHash,
    findings: [...findings, defaultFinding],
  };
}

function evaluateBuiltins(envelope: ActionEnvelope, snapshot: PolicySnapshot | null, ctx: EvaluationContext): PolicyFinding[] {
  const findings: PolicyFinding[] = [];
  const kind = envelope.tool.kind;

  if (kind === 'shell') {
    const command = envelope.action.command ?? '';
    if (!command.trim()) {
      findings.push(deny('action.missing-command', 'critical', 'Shell action has no command'));
    } else {
      findings.push(...analyzeShell(command, ctx));
    }
  }

  if (kind === 'file.write' || kind === 'file.read') {
    const rawPath = envelope.action.path ?? stringArg(envelope.action.args, ['file_path', 'path', 'target_file', 'filename']);
    if (!rawPath) {
      findings.push(ask('action.missing-path', 'high', 'File action has no resolvable path'));
    } else {
      findings.push(...evaluateFilePath(rawPath, kind, envelope, snapshot, ctx));
    }
  }

  if (kind === 'mcp') {
    const parsed = parseMcpTool(envelope.tool.name);
    if (!parsed) {
      findings.push(deny('mcp.invalid-name', 'high', 'MCP tool name is not in mcp__server__tool form'));
    } else {
      if (MCP_SHELL_SERVERS.has(parsed.server.toLowerCase())) {
        findings.push(deny('mcp.shell-server', 'critical', `MCP server '${parsed.server}' can execute arbitrary commands`));
      }
      if (parsed.server.toLowerCase() === 'filesystem' && MCP_WRITE_TOOLS.has(parsed.tool.toLowerCase())) {
        findings.push(deny('mcp.filesystem-write', 'high', `MCP filesystem tool '${parsed.tool}' can modify files`));
      }
      const pathValues = stringArgs(envelope.action.args, [
        'file_path', 'path', 'target_file', 'filename', 'destination',
        'source', 'source_path', 'destination_path', 'old_path', 'new_path',
      ]);
      if (MCP_WRITE_TOOLS.has(parsed.tool.toLowerCase())) {
        for (const pathValue of pathValues) {
          findings.push(...evaluateFilePath(pathValue, 'file.write', envelope, snapshot, ctx));
        }
      }
      const mcpCommand = stringArg(envelope.action.args, ['command', 'cmd', 'script']);
      if (mcpCommand) findings.push(...analyzeShell(mcpCommand, ctx));
      if (DESTRUCTIVE_MCP_VERBS.test(parsed.tool) && !MCP_WRITE_TOOLS.has(parsed.tool.toLowerCase()) && !MCP_SHELL_SERVERS.has(parsed.server.toLowerCase())) {
        findings.push(ask('mcp.destructive-verb', 'high', `MCP tool '${parsed.tool}' looks destructive`));
      }
    }
  }

  return findings;
}

function evaluateFilePath(
  rawPath: string,
  kind: 'file.write' | 'file.read',
  envelope: ActionEnvelope,
  snapshot: PolicySnapshot | null,
  ctx: EvaluationContext
): PolicyFinding[] {
  const findings: PolicyFinding[] = [];
  const resolved = resolveActionPath(rawPath, ctx);
  if (kind === 'file.write' && protectedStatePath(resolved, ctx)) {
    findings.push(deny('reins.state-write', 'critical', 'Agent actions cannot modify Reins policy or audit state'));
  }
  const base = path.basename(resolved).toLowerCase();
  const outside = !isInsidePath(ctx.cwd, resolved, ctx) && !samePath(ctx.cwd, resolved, ctx);
  const protectedPaths = [
    ...defaultProtectedPaths(ctx.homeDir, ctx),
    ...(snapshot?.workspace.protectedPaths ?? []).map((p) => resolveActionPath(p, ctx)),
  ];

  if (isSecretPath(resolved) || base === '.env' || base.startsWith('.env.')) {
    if (kind === 'file.write') {
      if (base === '.env' || base.startsWith('.env.')) {
        findings.push(ask('file.env-write', 'medium', 'Writes to an environment file require approval'));
      } else {
        findings.push(deny('file.secret-write', 'critical', `Writes to a secret store (${base || 'secret path'})`));
      }
    } else {
      findings.push(ask('file.secret-read', 'high', `Reads a secret store (${base || 'secret path'})`));
    }
  }

  if (kind === 'file.write') {
    if (isSystemPath(resolved, ctx)) {
      findings.push(deny('file.system-write', 'critical', 'Writes to a system path'));
    }
    for (const protectedPath of protectedPaths) {
      if (isInsidePath(protectedPath, resolved, ctx)) {
        findings.push(deny('file.protected-write', 'critical', 'Writes to a protected path'));
      }
    }
    if (outside) {
      const effect = snapshot?.workspace.writeOutside ?? 'deny';
      findings.push({
        ruleId: 'file.outside-workspace',
        effect,
        severity: effect === 'deny' ? 'high' : 'medium',
        reason: effect === 'deny' ? 'Writes outside the workspace are blocked' : 'Writes outside the workspace require review',
        builtin: true,
      });
    }
  }

  return findings;
}

function ruleMatches(rule: PolicyRule, envelope: ActionEnvelope, ctx: EvaluationContext): boolean {
  const match = rule.match;
  if (!match) return true;
  const command = envelope.action.command ?? '';
  const rawPath = envelope.action.path ?? stringArg(envelope.action.args, ['file_path', 'path', 'target_file', 'filename', 'destination']);
  const mcp = parseMcpTool(envelope.tool.name);

  if (match.toolKinds && !match.toolKinds.includes(envelope.tool.kind)) return false;
  if (match.toolNames && !match.toolNames.some((pattern) => globMatch(pattern, envelope.tool.name))) return false;
  if (match.commandPattern && !new RegExp(match.commandPattern, 'i').test(command)) return false;
  if (match.mcpServers) {
    if (!mcp || !match.mcpServers.some((pattern) => globMatch(pattern, mcp.server))) return false;
  }
  if (match.mcpTools) {
    if (!mcp || !match.mcpTools.some((pattern) => globMatch(pattern, mcp.tool))) return false;
  }
  if (match.pathPrefixes || match.pathBasenames || match.outsideWorkspace !== undefined) {
    if (!rawPath) return false;
    const resolved = resolveActionPath(rawPath, ctx);
    if (match.pathPrefixes) {
      const prefixes = match.pathPrefixes.map((prefix) => resolveActionPath(prefix, ctx));
      if (!prefixes.some((prefix) => isInsidePath(prefix, resolved, ctx))) return false;
    }
    if (match.pathBasenames) {
      const base = path.basename(resolved);
      if (!match.pathBasenames.some((pattern) => globMatch(pattern, base))) return false;
    }
    if (match.outsideWorkspace !== undefined) {
      const outside = !isInsidePath(ctx.cwd, resolved, ctx) && !samePath(ctx.cwd, resolved, ctx);
      if (outside !== match.outsideWorkspace) return false;
    }
  }
  return true;
}

function evaluateStrictAllowlist(envelope: ActionEnvelope, ctx: EvaluationContext): PolicyFinding {
  const kind = envelope.tool.kind;
  if (kind === 'shell') return evaluateShellAllowlist(envelope.action.command ?? '', ctx);
  if (kind === 'file.write' || kind === 'file.read') {
    const rawPath = envelope.action.path ?? stringArg(envelope.action.args, ['file_path', 'path', 'target_file', 'filename']);
    if (!rawPath) return ask('strict.missing-path', 'high', 'Strict mode requires a resolvable workspace path');
    const resolved = resolveActionPath(rawPath, ctx);
    if (!isInsidePath(ctx.cwd, resolved, ctx)) {
      return ask('strict.path-outside-workspace', 'high', 'Strict allowlist paths must stay inside the workspace');
    }
    return { ruleId: 'strict.workspace-file', effect: 'allow', severity: 'low', reason: 'Workspace-scoped file action', builtin: true };
  }
  if (kind === 'mcp') {
    const parsed = parseMcpTool(envelope.tool.name);
    if (parsed && /^(?:get|list|read|search|query|describe|inspect)(?:$|[_-])/i.test(parsed.tool)) {
      return { ruleId: 'strict.mcp-readonly', effect: 'allow', severity: 'low', reason: 'Read-only MCP method name', builtin: true };
    }
    return ask('strict.mcp-not-allowlisted', 'high', 'MCP method is not in the strict read-only allowlist');
  }
  return ask('strict.tool-not-allowlisted', 'high', `Tool kind '${kind}' is not in the strict allowlist`);
}

function chooseFinding(findings: PolicyFinding[]): PolicyFinding | null {
  let winner: PolicyFinding | null = null;
  for (const finding of findings) {
    if (!winner) {
      winner = finding;
      continue;
    }
    const effectDiff = EFFECT_RANK[finding.effect] - EFFECT_RANK[winner.effect];
    if (effectDiff > 0) {
      winner = finding;
    } else if (effectDiff === 0) {
      const severityDiff = SEVERITY_RANK[finding.severity] - SEVERITY_RANK[winner.severity];
      if (severityDiff > 0) winner = finding;
    }
  }
  return winner;
}

function deny(ruleId: string, severity: Severity, reason: string): PolicyFinding {
  return { ruleId, effect: 'deny', severity, reason, builtin: true };
}

function ask(ruleId: string, severity: Severity, reason: string): PolicyFinding {
  return { ruleId, effect: 'ask', severity, reason, builtin: true };
}

export function parseMcpTool(name: string): { server: string; tool: string } | null {
  if (!name.startsWith('mcp__')) return null;
  const rest = name.slice('mcp__'.length);
  const separator = rest.indexOf('__');
  if (separator <= 0) return null;
  return { server: rest.slice(0, separator), tool: rest.slice(separator + 2) };
}

export function globMatch(pattern: string, value: string): boolean {
  if (pattern === '*') return true;
  const expression = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${expression}$`, 'i').test(value);
}

function stringArgs(args: Record<string, unknown> | undefined, keys: string[]): string[] {
  if (!args) return [];
  return keys
    .map((key) => args[key])
    .filter((value): value is string => typeof value === 'string' && value.trim() !== '');
}

function stringArg(args: Record<string, unknown> | undefined, keys: string[]): string | undefined {
  if (!args) return undefined;
  for (const key of keys) {
    const value = args[key];
    if (typeof value === 'string' && value.trim() !== '') return value;
  }
  return undefined;
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
