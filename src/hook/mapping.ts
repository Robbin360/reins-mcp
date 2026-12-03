import fs from 'node:fs';
import type { Decision } from '../policy-engine/index.js';

export function emitDecision(decision: Decision, hookEventName = 'PreToolUse'): void {
  if (decision.effect === 'deny') {
    writeStderr(
      [
        'Reins blocked this action.',
        `  Rule:   ${decision.ruleId}`,
        `  Reason: ${decision.reason}`,
        `  Policy: ${decision.policyVersion}`,
        '',
        'The action did not run. Do not retry it without changing the request or the policy.',
      ].join('\n') + '\n'
    );
    return;
  }

  if (decision.effect === 'ask') {
    const reason = `Reins requires approval (${decision.ruleId}): ${decision.reason}`;
    const payload = {
      hookSpecificOutput: {
        hookEventName,
        permissionDecision: 'ask',
        permissionDecisionReason: reason,
      },
      systemMessage: reason,
    };
    writeStdout(`${JSON.stringify(payload)}\n`);
  }
}

export function emitInternalDeny(reason: string): void {
  writeStderr(
    [
      'Reins blocked this action (fail-closed).',
      `  Rule:   hook.internal-error`,
      `  Reason: ${reason}`,
      '',
      'The hook could not complete securely. Fix the hook or its local policy before retrying.',
    ].join('\n') + '\n'
  );
}

export function writeStdout(value: string): void {
  try {
    fs.writeSync(1, value);
  } catch {
    // A closed stdout must not turn a deny into an allow.
  }
}

export function writeStderr(value: string): void {
  try {
    fs.writeSync(2, value);
  } catch {
    // Nothing else we can do; the exit code still carries the decision.
  }
}

export function tinyDecision(effect: 'deny' | 'ask' | 'allow', ruleId: string, reason: string, policyVersion = '0.5.0-builtin'): Decision {
  return {
    effect,
    ruleId,
    reason,
    severity: effect === 'deny' ? 'critical' : effect === 'ask' ? 'high' : 'low',
    policyVersion,
    policySource: 'builtin',
    findings: [],
  };
}
