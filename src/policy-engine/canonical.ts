// GENERATED from reins-platform/packages/policy-engine/src/canonical.ts
// Do not edit here. Run: npm run sync:policy-engine

import { createHash } from 'node:crypto';

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortValue);
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      if (record[key] !== undefined) sorted[key] = sortValue(record[key]);
    }
    return sorted;
  }
  return value;
}

/** Stable JSON used for hashes. Key order never changes the result. */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

export function sha256Hex(input: string | Buffer): string {
  return createHash('sha256').update(input).digest('hex');
}

export function hashObject(value: unknown): string {
  return `sha256:${sha256Hex(canonicalJson(value))}`;
}

/** Hash a legacy v1 policy document while excluding its own `hash` field. */
export function hashPolicyDocument(document: Record<string, unknown>): string {
  const copy: Record<string, unknown> = { ...document };
  delete copy.hash;
  return hashObject(copy);
}

/** The exact canonical payload covered by a v2 policy's hash and signature. */
export function policyV2SigningPayload(document: Record<string, unknown>): Record<string, unknown> {
  const copy: Record<string, unknown> = { ...document };
  delete copy.hash;
  delete copy.signature;
  return copy;
}

/** Hash a v2 policy over the same payload that is signed. */
export function hashPolicyV2Document(document: Record<string, unknown>): string {
  return hashObject(policyV2SigningPayload(document));
}
