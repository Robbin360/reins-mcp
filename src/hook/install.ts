import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export type InstallScope = 'project' | 'global' | 'user';

export interface InstallOptions {
  scope?: InstallScope;
  settingsPath?: string;
  print?: boolean;
}

export interface InstallResult {
  settingsPath: string;
  preCommand: string;
  postCommand: string;
  written: boolean;
}

export interface UninstallResult {
  settingsPath: string;
  written: boolean;
  removedPre: number;
  removedPost: number;
}

type Settings = Record<string, unknown>;

export function installHook(options: InstallOptions = {}): InstallResult {
  const settingsPath = resolveSettingsPath(options);
  const preCommand = hookCommand('pre');
  const postCommand = hookCommand('post');
  const settings = fs.existsSync(settingsPath) ? readSettings(settingsPath) : {};
  const hooks = isRecord(settings.hooks) ? { ...settings.hooks } : {};

  hooks.PreToolUse = mergeHookEvent(hooks.PreToolUse, preCommand);
  hooks.PostToolUse = mergeHookEvent(hooks.PostToolUse, postCommand);
  settings.hooks = hooks;

  if (options.print) return { settingsPath, preCommand, postCommand, written: false };
  writeSettingsAtomic(settingsPath, settings);
  return { settingsPath, preCommand, postCommand, written: true };
}

export function uninstallHook(options: InstallOptions = {}): UninstallResult {
  const settingsPath = resolveSettingsPath(options);
  if (!fs.existsSync(settingsPath)) {
    return { settingsPath, written: false, removedPre: 0, removedPost: 0 };
  }
  const settings = readSettings(settingsPath);
  if (!isRecord(settings.hooks)) {
    return { settingsPath, written: false, removedPre: 0, removedPost: 0 };
  }
  const hooks = { ...settings.hooks };
  const pre = removeReinsEntries(hooks.PreToolUse);
  const post = removeReinsEntries(hooks.PostToolUse);
  if (pre.removed === 0 && post.removed === 0) {
    return { settingsPath, written: false, removedPre: 0, removedPost: 0 };
  }
  hooks.PreToolUse = pre.entries;
  hooks.PostToolUse = post.entries;
  settings.hooks = hooks;
  writeSettingsAtomic(settingsPath, settings);
  return { settingsPath, written: true, removedPre: pre.removed, removedPost: post.removed };
}

export function currentSettings(options: InstallOptions = {}): Settings {
  const settingsPath = resolveSettingsPath(options);
  return fs.existsSync(settingsPath) ? readSettings(settingsPath) : {};
}

export function hookCommand(event: 'pre' | 'post'): string {
  const override = process.env.REINS_HOOK_COMMAND;
  if (override) return `${override} ${event} --client claude-code`;
  const moduleDir = path.dirname(fileURLToPath(import.meta.url));
  const bin = path.resolve(moduleDir, '..', 'bin', 'reins-hook.js');
  return [quotePart(process.execPath), quotePart(bin), event, '--client', 'claude-code'].join(' ');
}

function resolveSettingsPath(options: InstallOptions): string {
  if (options.settingsPath) return path.resolve(options.settingsPath);
  return options.scope === 'global' || options.scope === 'user'
    ? path.join(os.homedir(), '.claude', 'settings.json')
    : path.join(process.cwd(), '.claude', 'settings.json');
}

function mergeHookEvent(existing: unknown, command: string): unknown[] {
  const list = Array.isArray(existing) ? existing : [];
  const preserved = list.filter((entry) => !isReinsEntry(entry));
  return [{ hooks: [{ type: 'command', command }] }, ...preserved];
}

function removeReinsEntries(existing: unknown): { entries: unknown[]; removed: number } {
  const list = Array.isArray(existing) ? existing : [];
  const entries = list.filter((entry) => !isReinsEntry(entry));
  return { entries, removed: list.length - entries.length };
}

function isReinsEntry(entry: unknown): boolean {
  if (!isRecord(entry)) return false;
  if (entry._reins) return true;
  const hooks = entry.hooks;
  if (!Array.isArray(hooks)) return false;
  return hooks.some(
    (hook) => isRecord(hook) && typeof hook.command === 'string' && hook.command.includes('reins-hook')
  );
}

function readSettings(filePath: string): Settings {
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    throw new Error(`cannot parse ${filePath}: refusing to overwrite an invalid settings file`);
  }
  if (!isRecord(parsed)) throw new Error(`${filePath} must contain a JSON object`);
  return parsed;
}

function writeSettingsAtomic(settingsPath: string, settings: Settings): void {
  fs.mkdirSync(path.dirname(settingsPath), { recursive: true, mode: 0o700 });
  try { fs.chmodSync(path.dirname(settingsPath), 0o700); } catch { /* Windows ACLs are separate. */ }
  const temporary = `${settingsPath}.${process.pid}.tmp`;
  try {
    fs.writeFileSync(temporary, `${JSON.stringify(settings, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(temporary, settingsPath);
    try {
      fs.chmodSync(settingsPath, 0o600);
    } catch {
      // Windows ACLs are hardened separately with icacls.
    }
  } catch (error) {
    try {
      fs.rmSync(temporary, { force: true });
    } catch {
      // Preserve the original write error.
    }
    throw error;
  }
}

function quotePart(value: string): string {
  if (process.platform === 'win32') return `"${value.replace(/"/g, '\\"')}"`;
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}
