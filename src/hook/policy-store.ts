import fs from 'node:fs';
import path from 'node:path';
import {
  createBaselinePolicy,
  loadPolicyFile,
  serializePolicy,
  type PolicyLoadResult,
  type PolicyRule,
  type PolicySnapshot,
} from '../policy-engine/index.js';
import { appVersion } from '../version.js';
import type { HookEnvironment } from './env.js';

export interface InitPolicyOptions {
  force?: boolean;
  protectedPaths?: string[];
  rules?: PolicyRule[];
  tenantId?: string;
  version?: string;
}

export function loadHookPolicy(environment: HookEnvironment): PolicyLoadResult {
  return loadPolicyFile(environment.policyPath);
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
  if (fs.existsSync(environment.policyPath) && !options.force) {
    const existing = loadPolicyFile(environment.policyPath);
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
  const temporary = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, serializePolicy(policy), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(temporary, filePath);
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    // Windows does not expose POSIX modes; the file is still user-scoped.
  }
}

export function policyPathForDisplay(environment: HookEnvironment): string {
  return environment.policyPath;
}
