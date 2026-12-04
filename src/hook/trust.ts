import fs from 'node:fs';
import { TrustStore, type TrustedKey } from '../policy-engine/index.js';
import { PINNED_AUDIT_TRUST, PINNED_POLICY_TRUST } from '../trust/roots.js';
import type { HookEnvironment } from './env.js';

export function loadTrustStore(kind: 'policy' | 'audit', environment: HookEnvironment): TrustStore {
  const override = kind === 'policy' ? process.env.REINS_POLICY_TRUST_PATH : process.env.REINS_AUDIT_TRUST_PATH;
  // Test-only trust injection is never honored in production/sensitive mode.
  if (override && !environment.strict) return parseTrustStore(fs.readFileSync(override, 'utf8'));
  const pinned = kind === 'policy' ? PINNED_POLICY_TRUST : PINNED_AUDIT_TRUST;
  return new TrustStore(pinned.keys.map((key) => ({ keyId: key.keyId, publicKey: key.publicKey })));
}

export function parseTrustStore(raw: string): TrustStore {
  const parsed = JSON.parse(raw) as { keys?: TrustedKey[] };
  if (!parsed || !Array.isArray(parsed.keys) || parsed.keys.length === 0) {
    throw new Error('trust store must contain at least one key');
  }
  return new TrustStore(parsed.keys);
}

export function verifySignedDocument(document: Record<string, unknown>, trust: TrustStore): boolean {
  const { signature, ...body } = document;
  const keyId = document.keyId;
  return typeof signature === 'string' && typeof keyId === 'string'
    ? trust.verify(body, keyId, signature)
    : false;
}
