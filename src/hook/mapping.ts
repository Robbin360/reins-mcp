import fs from 'node:fs';
import type { Decision, Effect } from '../policy-engine/index.js';

export interface DecisionEmission {
  engineEffect: Effect;
  emittedEffect: 'deny' | 'ask' | 'allow';
  exitCode: 0 | 2;
  ruleId: string;
  reason: string;
  deliveryError?: string;
}

/** Map the engine decision to an explicit client capability before auditing. */
export function planDecision(decision: Decision, client: string): DecisionEmission {
  if (decision.effect === 'deny') {
    return {
      engineEffect: 'deny',
      emittedEffect: 'deny',
      exitCode: 2,
      ruleId: decision.ruleId,
      reason: decision.reason,
    };
  }
  if (decision.effect === 'ask' && client !== 'claude-code') {
    return {
      engineEffect: 'ask',
      emittedEffect: 'deny',
      exitCode: 2,
      ruleId: 'hook.ask-unsupported',
      reason: `Client '${client}' has no ASK capability; denying instead of allowing (engine rule ${decision.ruleId}: ${decision.reason})`,
    };
  }
  return {
    engineEffect: decision.effect,
    emittedEffect: decision.effect,
    exitCode: 0,
    ruleId: decision.ruleId,
    reason: decision.reason,
  };
}

/** Deliver an already-audited decision. ASK delivery failure is fail-closed. */
export function deliverDecision(emission: DecisionEmission): DecisionEmission {
  if (emission.emittedEffect === 'deny') {
    writeStderr(
      [
        'Reins blocked this action.',
        `  Rule:   ${emission.ruleId}`,
        `  Reason: ${emission.reason}`,
        '',
        'The action did not run. Do not retry it without changing the request or the policy.',
      ].join('\n') + '\n'
    );
    return emission;
  }
  if (emission.emittedEffect === 'ask') {
    const reason = `Reins requires approval (${emission.ruleId}): ${emission.reason}`;
    const payload = {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'ask',
        permissionDecisionReason: reason,
      },
      systemMessage: reason,
    };
    try {
      // Do not swallow EPIPE here: exit 0 without this JSON would allow the action.
      fs.writeSync(1, `${JSON.stringify(payload)}\n`);
      return emission;
    } catch (error) {
      const deliveryError = error instanceof Error ? error.message : String(error);
      const denied: DecisionEmission = {
        ...emission,
        emittedEffect: 'deny',
        exitCode: 2,
        ruleId: 'hook.ask-delivery-failed',
        reason: `ASK could not be delivered to the client; denying fail-closed (${deliveryError})`,
        deliveryError,
      };
      writeStderr(
        `Reins blocked this action.\n  Rule:   hook.ask-delivery-failed\n  Reason: ${denied.reason}\n`
      );
      return denied;
    }
  }
  return emission;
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
    // CLI output errors do not affect the PreToolUse decision path above.
  }
}

export function writeStderr(value: string): void {
  try {
    fs.writeSync(2, value);
  } catch {
    // A deny still has exit code 2 even if stderr is unavailable.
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
