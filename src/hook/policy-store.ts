import fs from 'node:fs';
import path from 'node:path';
import {
  createBaselinePolicy,
  loadPolicyFile,
  serializePolicy,
  type PolicyLoadResult,
  type PolicyRule,
  type PolicySnapshot,
  type PreviousPolicyState,
} from '../policy-engine/index.js';
import { appVersion } from '../version.js';
import type { HookEnvironment } from './env.js';
import { loadTrustStore } from './trust.js';
import { hardenWindowsAcl } from './acl.js';

export interface InitPolicyOptions {
  force?: boolean;
  protectedPaths?: string[];
  rules?: PolicyRule[];
  tenantId?: string;
  version?: string;
}

export function loadHookPolicy(environment: HookEnvironment): PolicyLoadResult {
  let previous: PreviousPolicyState | undefined;
  try {
    previous = readPolicyState(environment.policyStatePath);
    const loaded = loadPolicyFile(environment.policyPath, new Date(), {
      strict: environment.strict,
      trustStore: loadTrustStore('policy', environment),
      previous,
    });
    if (loaded.snapshot?.schema === 'reins.policy.v1' && previous) {
      return invalidPolicy('cannot downgrade a signed v2 policy to unsigned v1');
    }
    if (loaded.snapshot?.schema === 'reins.policy.v2') {
      const snapshot = loaded.snapshot;
      if (!previous || snapshot.sequence > previous.sequence) {
        writePolicyState(environment.policyStatePath, {
          sequence: snapshot.sequence,
          hash: snapshot.hash,
          policyId: snapshot.policyId,
          tenantId: snapshot.tenantId,
          keyId: snapshot.keyId,
        });
      }
    }
    return loaded;
  } catch (error) {
    return invalidPolicy(error instanceof Error ? error.message : String(error));
  }
}

function invalidPolicy(reason: string): PolicyLoadResult {
  return { snapshot: null, source: 'builtin', valid: false, reason, issues: [reason] };
}

function readPolicyState(filePath: string): PreviousPolicyState | undefined {
  if (!fs.existsSync(filePath)) return undefined;
  const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as Partial<PreviousPolicyState>;
  if (
    !Number.isSafeInteger(parsed.sequence) || (parsed.sequence ?? 0) < 1 ||
    typeof parsed.hash !== 'string' ||
    typeof parsed.policyId !== 'string' ||
    typeof parsed.tenantId !== 'string' ||
    typeof parsed.keyId !== 'string'
  ) {
    throw new Error('policy anti-rollback state is corrupt');
  }
  return parsed as PreviousPolicyState;
}

function writePolicyState(filePath: string, state: PreviousPolicyState): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  try { fs.chmodSync(path.dirname(filePath), 0o700); } catch { /* Windows ACLs are separate. */ }
  const temporary = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify(state, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(temporary, filePath);
  const acl = hardenWindowsAcl([filePath]);
  if (!acl.ok) throw new Error(`could not harden policy state ACL: ${acl.errors.join('; ')}`);
}

export function createPolicy(options: InitPolicyOptions = {}): PolicySnapshot {
  return createBaselinePolicy({
    version: options.version ?? `${appVersion()}-local`,
    tenantId: options.tenantId ?? 'local',
    protectedPaths: options.protectedPaths ?? [],
    rules: options.rules ?? [],
  });
}

export function initPolicy(environment: HookEnvironment, options: InitPolicyOptions = {}): { created: boolean; path: string; policy: PolicySnapshot } {
  if (environment.strict) {
    throw new Error('production requires a control-plane-signed reins.policy.v2 snapshot; local policy init creates non-strict v1 only');
  }
  if (fs.existsSync(environment.policyPath) && !options.force) {
    const existing = loadHookPolicy(environment);
    if (existing.snapshot) {
      return { created: false, path: environment.policyPath, policy: existing.snapshot };
    }
    throw new Error(`policy exists but is invalid: ${existing.reason ?? 'unknown error'}; use --force to replace it`);
  }
  const policy = createPolicy(options);
  writePolicy(environment.policyPath, policy);
  return { created: true, path: environment.policyPath, policy };
}

export function writePolicy(filePath: string, policy: PolicySnapshot): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  try { fs.chmodSync(path.dirname(filePath), 0o700); } catch { /* Windows ACLs are separate. */ }
  const temporary = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, serializePolicy(policy), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(temporary, filePath);
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    // Windows uses explicit ACLs below.
  }
  const acl = hardenWindowsAcl([filePath]);
  if (!acl.ok) throw new Error(`could not harden policy ACL: ${acl.errors.join('; ')}`);
}

export function policyPathForDisplay(environment: HookEnvironment): string {
  return environment.policyPath;
}
