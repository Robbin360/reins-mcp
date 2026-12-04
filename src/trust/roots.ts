/** Public trust roots pinned in the package. Private keys are never shipped. */
export const PINNED_POLICY_TRUST = {
  schema: 'reins.trust.v1',
  keys: [
    {
      keyId: 'reins-policy-root-2026-12',
      algorithm: 'Ed25519',
      publicKey: 'MCowBQYDK2VwAyEAaI8+SPcXcQVEWyIVr8GXdqPQdxtXrt9yFrn3ZHVYpUM=',
    },
  ],
} as const;

export const PINNED_AUDIT_TRUST = {
  schema: 'reins.trust.v1',
  keys: [
    {
      keyId: 'reins-audit-root-2026-12',
      algorithm: 'Ed25519',
      publicKey: 'MCowBQYDK2VwAyEA6sHIwC0ApvHmxe8cUz49sU1Kxngp/K82De0upCB6OVM=',
    },
  ],
} as const;
