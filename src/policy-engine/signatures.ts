// GENERATED from reins-platform/packages/policy-engine/src/signatures.ts
// Do not edit here. Run: npm run sync:policy-engine

import {
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
  type KeyObject,
} from 'node:crypto';
import { canonicalJson } from './canonical.js';

/** A caller-supplied Ed25519 public key. `publicKey` is SPKI DER in base64. */
export interface TrustedKey {
  keyId: string;
  publicKey: string;
}

/** A Node private key object or a PEM-encoded Ed25519 private key. */
export type Ed25519PrivateKey = KeyObject | string;

function decodeBase64(value: string): Buffer | null {
  if (
    value.length === 0 ||
    value.length % 4 !== 0 ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)
  ) {
    return null;
  }
  const decoded = Buffer.from(value, 'base64');
  return decoded.toString('base64') === value ? decoded : null;
}

function trustedPublicKey(key: TrustedKey): KeyObject {
  if (typeof key.keyId !== 'string' || key.keyId.trim() === '') {
    throw new Error('Trusted key keyId must be a non-empty string');
  }
  if (typeof key.publicKey !== 'string') {
    throw new Error(`Trusted key ${key.keyId} publicKey must be SPKI DER base64`);
  }
  const der = decodeBase64(key.publicKey);
  if (!der) throw new Error(`Trusted key ${key.keyId} publicKey must be SPKI DER base64`);
  let publicKey: KeyObject;
  try {
    publicKey = createPublicKey({ key: der, format: 'der', type: 'spki' });
  } catch {
    throw new Error(`Trusted key ${key.keyId} publicKey must be SPKI DER base64`);
  }
  if (publicKey.asymmetricKeyType !== 'ed25519') {
    throw new Error(`Trusted key ${key.keyId} must be an Ed25519 public key`);
  }
  return publicKey;
}

/** Sign canonical JSON with Ed25519 and return a base64 signature. */
export function signCanonicalJson(value: unknown, privateKey: Ed25519PrivateKey): string {
  const key = typeof privateKey === 'string' ? createPrivateKey(privateKey) : privateKey;
  if (key.type !== 'private' || key.asymmetricKeyType !== 'ed25519') {
    throw new Error('An Ed25519 private key is required');
  }
  const payload = Buffer.from(canonicalJson(value), 'utf8');
  return sign(null, payload, key).toString('base64');
}

/** Verify a base64 Ed25519 signature over canonical JSON. */
export function verifyCanonicalJson(
  value: unknown,
  signature: string,
  publicKey: KeyObject | string
): boolean {
  try {
    const signatureBytes = decodeBase64(signature);
    if (!signatureBytes || signatureBytes.length !== 64) return false;
    const key = typeof publicKey === 'string'
      ? trustedPublicKey({ keyId: 'supplied', publicKey })
      : publicKey;
    if (key.asymmetricKeyType !== 'ed25519') return false;
    const payload = Buffer.from(canonicalJson(value), 'utf8');
    return verify(null, payload, key, signatureBytes);
  } catch {
    return false;
  }
}

/** An explicit caller-provided set of trusted Ed25519 verification keys. */
export class TrustStore {
  private readonly keys = new Map<string, KeyObject>();

  constructor(keys: readonly TrustedKey[] = []) {
    for (const key of keys) this.addKey(key);
  }

  addKey(key: TrustedKey): this {
    if (this.keys.has(key.keyId)) throw new Error(`Duplicate trusted keyId: ${key.keyId}`);
    this.keys.set(key.keyId, trustedPublicKey(key));
    return this;
  }

  has(keyId: string): boolean {
    return this.keys.has(keyId);
  }

  /** Verify only with the trusted key whose ID exactly matches `keyId`. */
  verify(value: unknown, keyId: string, signature: string): boolean {
    const key = this.keys.get(keyId);
    return key ? verifyCanonicalJson(value, signature, key) : false;
  }
}
