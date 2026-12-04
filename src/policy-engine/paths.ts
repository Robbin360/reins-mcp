// GENERATED from reins-platform/packages/policy-engine/src/paths.ts
// Do not edit here. Run: npm run sync:policy-engine

import fs from 'node:fs';
import path from 'node:path';
import type { EvaluationContext } from './types.js';

const SECRET_DIR_NAMES = new Set([
  '.ssh',
  '.aws',
  '.gnupg',
  '.kube',
  '.azure',
  '.docker',
  '.npm',
  '.pypirc',
  '.netrc',
  '.config',
]);

const SECRET_BASENAMES = new Set([
  '.env',
  '.env.local',
  '.env.production',
  '.env.development',
  '.npmrc',
  '.pypirc',
  '.netrc',
  'credentials',
  'authorized_keys',
  'id_rsa',
  'id_dsa',
  'id_ecdsa',
  'id_ed25519',
  'known_hosts',
  'config.json',
]);

const SECRET_PATH_FRAGMENTS = [
  '/.ssh/',
  '/.aws/',
  '/.gnupg/',
  '/.kube/',
  '/.azure/',
  '/.docker/config.json',
  '/.config/gcloud/',
  '/.config/gh/',
  '/.npmrc',
  '/.pypirc',
  '/.netrc',
  '/authorized_keys',
  '/id_rsa',
  '/id_ed25519',
  '/credentials',
  '/.env',
];

export function isWindowsPlatform(ctx: Pick<EvaluationContext, 'platform'>): boolean {
  return (ctx.platform ?? process.platform) === 'win32';
}

export function pathApi(ctx: Pick<EvaluationContext, 'platform'>): typeof path.win32 | typeof path.posix {
  return isWindowsPlatform(ctx) ? path.win32 : path.posix;
}

export function expandHome(raw: string, homeDir: string): string {
  let value = raw.trim();
  const home = homeDir.replace(/[\\/]+$/, '');
  if (value === '~') return home;
  if (value.startsWith('~/') || value.startsWith('~\\')) return home + value.slice(1);
  value = value
    .replace(/^\$HOME(?=\/|\\|$)/, home)
    .replace(/^\$\{HOME\}(?=\/|\\|$)/, home)
    .replace(/^%USERPROFILE%(?=\/|\\|$)/i, home)
    .replace(/^\$env:USERPROFILE(?=\/|\\|$)/i, home);
  return value;
}

export function expandEnvironment(raw: string, ctx: EvaluationContext): string {
  const env = ctx.env ?? process.env;
  const lookup = (name: string): string | undefined => {
    const direct = env[name];
    if (direct) return direct;
    const upper = Object.keys(env).find((key) => key.toUpperCase() === name.toUpperCase());
    if (upper && env[upper]) return env[upper];
    if (name.toUpperCase() === 'HOME' || name.toUpperCase() === 'USERPROFILE') return ctx.homeDir;
    return undefined;
  };
  const expand = (name: string, original: string): string => lookup(name) ?? original;
  return raw
    .trim()
    .replace(/^%([^%]+)%(?=[\\/]|$)/, (whole, name: string) => expand(name, whole))
    .replace(/^\$env:([A-Za-z_]\w*)(?=[\\/]|$)/i, (whole, name: string) => expand(name, whole))
    .replace(/^\$\{([A-Za-z_]\w*)\}(?=[\\/]|$)/, (whole, name: string) => expand(name, whole))
    .replace(/^\$([A-Za-z_]\w*)(?=[\\/]|$)/, (whole, name: string) => expand(name, whole));
}

export function hasUnexpandedEnvironmentVariable(value: string): boolean {
  return /^(?:%[^%]+%|\$env:[A-Za-z_]\w*|\$\{?[A-Za-z_]\w*)(?:[\\/]|$)/i.test(value.trim());
}

export function resolveActionPath(
  raw: string,
  ctx: EvaluationContext,
  base?: string
): string {
  const expanded = expandHome(expandEnvironment(raw, ctx), ctx.homeDir);
  const api = pathApi(ctx);
  const cwd = base ?? ctx.cwd;
  return canonicalizePath(api.resolve(cwd, expanded), ctx);
}

/**
 * Resolve symlinks, junctions, UNC aliases and Windows 8.3 names. For a new
 * file, canonicalize the nearest existing ancestor and append the missing
 * components. If no ancestor can be resolved, retain the lexical absolute path.
 */
export function canonicalizePath(value: string, ctx: EvaluationContext): string {
  const api = pathApi(ctx);
  const absolute = api.resolve(value);
  // Tests may evaluate another OS's path syntax on the current host.
  if (ctx.platform && ctx.platform !== process.platform) return normalizePath(absolute, ctx);

  const suffix: string[] = [];
  let current = absolute;
  for (let depth = 0; depth < 256; depth++) {
    try {
      const real = stripWindowsDevicePrefix(fs.realpathSync.native(current));
      let result = real;
      for (let index = suffix.length - 1; index >= 0; index--) {
        result = api.join(result, suffix[index]);
      }
      return normalizePath(result, ctx);
    } catch {
      // The component does not exist yet; walk to its parent.
    }
    const parent = api.dirname(current);
    if (parent === current) break;
    suffix.push(api.basename(current));
    current = parent;
  }
  return normalizePath(absolute, ctx);
}

function stripWindowsDevicePrefix(value: string): string {
  if (/^\\\\\?\\UNC\\/i.test(value)) return `\\\\${value.slice(8)}`;
  if (/^\\\\\?\\[a-z]:/i.test(value)) return value.slice(4);
  return value;
}

export function protectedStatePath(value: string, ctx: EvaluationContext): string | null {
  for (const root of ctx.protectedStatePaths ?? []) {
    if (isInsidePath(root, value, ctx)) return root;
  }
  return null;
}

export function normalizePath(value: string, ctx: Pick<EvaluationContext, 'platform'>): string {
  const api = pathApi(ctx);
  let normalized = api.normalize(value);
  if (isWindowsPlatform(ctx)) normalized = normalized.toLowerCase();
  return normalized.replace(/[\\/]+$/, '') || api.sep;
}

function comparisonPath(value: string, ctx: EvaluationContext): string {
  const api = pathApi(ctx);
  const expanded = expandHome(expandEnvironment(value, ctx), ctx.homeDir);
  return canonicalizePath(api.resolve(ctx.cwd, expanded), ctx);
}

export function samePath(a: string, b: string, ctx: EvaluationContext): boolean {
  return comparisonPath(a, ctx) === comparisonPath(b, ctx);
}

export function isInsidePath(parent: string, child: string, ctx: EvaluationContext): boolean {
  const api = pathApi(ctx);
  const p = comparisonPath(parent, ctx);
  const c = comparisonPath(child, ctx);
  return c === p || c.startsWith(p.endsWith(api.sep) ? p : p + api.sep);
}

export function isRootPath(value: string, ctx: Pick<EvaluationContext, 'platform'>): boolean {
  const api = pathApi(ctx);
  const normalized = normalizePath(value, ctx);
  if (normalized === api.parse(normalized).root) return true;
  if (/^[a-z]:[\\/]?$/i.test(value.trim())) return true;
  if (/^[\\/]+$/.test(value.trim())) return true;
  return false;
}

export function isGlobRoot(value: string): boolean {
  return /^[\\/]+\*+$/.test(value.trim()) || /^[a-z]:[\\/]\*+$/i.test(value.trim());
}

export function isSystemPath(value: string, ctx: EvaluationContext): boolean {
  const normalized = comparisonPath(value, ctx);
  if (isWindowsPlatform(ctx)) {
    return [
      'c:\\windows',
      'c:\\program files',
      'c:\\program files (x86)',
      'c:\\programdata',
      'c:\\system volume information',
      'c:\\$recycle.bin',
    ].some((prefix) => normalized === prefix || normalized.startsWith(prefix + '\\'));
  }
  // /var as a whole is not a system path: macOS keeps per-user temporary
  // directories under /var/folders, and projects may legitimately live under
  // /var/www. Only the sensitive system subtrees are denied.
  return [
    '/etc',
    '/usr',
    '/bin',
    '/sbin',
    '/boot',
    '/dev',
    '/proc',
    '/sys',
    '/library',
    '/system',
    '/applications',
    '/private/etc',
    '/var/lib',
    '/var/log',
    '/var/db',
    '/var/root',
    '/var/spool',
    '/var/audit',
    '/var/backups',
    '/var/cache',
    '/var/crash',
    '/var/mail',
    '/var/empty',
    '/var/run',
    '/private/var/lib',
    '/private/var/log',
    '/private/var/db',
    '/private/var/root',
    '/private/var/spool',
    '/private/var/audit',
    '/private/var/backups',
    '/private/var/cache',
    '/private/var/crash',
    '/private/var/mail',
    '/private/var/empty',
    '/private/var/run',
  ].some((prefix) => normalized === prefix || normalized.startsWith(prefix + '/'));
}

export function isTempPath(value: string, ctx: EvaluationContext): boolean {
  const normalized = comparisonPath(value, ctx);
  const tempRoots = new Set<string>();
  const api = pathApi(ctx);
  tempRoots.add(comparisonPath(api.join(ctx.homeDir, 'AppData', 'Local', 'Temp'), ctx));
  tempRoots.add(comparisonPath('/tmp', ctx));
  tempRoots.add(comparisonPath('/var/tmp', ctx));
  tempRoots.add(comparisonPath('/private/tmp', ctx));
  // macOS per-user temporary directories.
  tempRoots.add(comparisonPath('/var/folders', ctx));
  tempRoots.add(comparisonPath('/private/var/folders', ctx));
  const envTemp = (ctx.env ?? process.env).TEMP ?? (ctx.env ?? process.env).TMPDIR;
  if (envTemp) tempRoots.add(comparisonPath(envTemp, ctx));
  for (const root of tempRoots) {
    if (normalized === root || normalized.startsWith(root + api.sep)) return true;
  }
  return false;
}

export function secretPathKind(value: string): string | null {
  const normalized = value.replace(/\\/g, '/').toLowerCase();
  const base = normalized.split('/').filter(Boolean).pop() ?? '';
  const parts = normalized.split('/').filter(Boolean);
  for (const part of parts) {
    if (SECRET_DIR_NAMES.has(part) && part !== '.config') return part;
  }
  if (base === '.env' || base.startsWith('.env.')) return '.env';
  if (base === 'config.json' && /(?:^|\/)\.docker\//.test(normalized)) return '.docker/config.json';
  if (SECRET_BASENAMES.has(base) && /(?:^|\/)(?:\.ssh|\.aws|\.gnupg|\.kube|\.azure|\.npm|\.config)\//.test(normalized)) {
    return base;
  }
  for (const fragment of SECRET_PATH_FRAGMENTS) {
    if (normalized.includes(fragment)) return fragment.replace(/\//g, '');
  }
  return null;
}

export function hasParentTraversal(value: string): boolean {
  const normalized = value.replace(/\\/g, '/');
  return normalized.split('/').includes('..');
}

export function isSecretPath(value: string): boolean {
  return secretPathKind(value) !== null;
}

/** Default protected locations. A policy snapshot can add more, never remove these. */
export function defaultProtectedPaths(homeDir: string, ctx: Pick<EvaluationContext, 'platform'>): string[] {
  const api = pathApi(ctx);
  return [
    api.join(homeDir, '.ssh'),
    api.join(homeDir, '.aws'),
    api.join(homeDir, '.gnupg'),
    api.join(homeDir, '.kube'),
    api.join(homeDir, '.azure'),
    api.join(homeDir, '.config', 'gcloud'),
    api.join(homeDir, '.config', 'gh'),
    api.join(homeDir, '.docker'),
  ];
}
