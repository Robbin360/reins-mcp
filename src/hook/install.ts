import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export type InstallScope = 'project' | 'global';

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

type Settings = Record<string, unknown>;

export function installHook(options: InstallOptions = {}): InstallResult {
  const settingsPath = options.settingsPath
    ? path.resolve(options.settingsPath)
    : options.scope === 'global'
      ? path.join(os.homedir(), '.claude', 'settings.json')
      : path.join(process.cwd(), '.claude', 'settings.json');

  const preCommand = hookCommand('pre');
  const postCommand = hookCommand('post');
  const settings = fs.existsSync(settingsPath) ? readSettings(settingsPath) : {};
  const hooks = isRecord(settings.hooks) ? { ...settings.hooks } : {};

  hooks.PreToolUse = mergeHookEvent(hooks.PreToolUse, preCommand);
  hooks.PostToolUse = mergeHookEvent(hooks.PostToolUse, postCommand);
  settings.hooks = hooks;

  if (options.print) {
    return { settingsPath, preCommand, postCommand, written: false };
  }

  fs.mkdirSync(path.dirname(settingsPath), { recursive: true, mode: 0o700 });
  const temporary = `${settingsPath}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify(settings, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(temporary, settingsPath);
  try {
    fs.chmodSync(settingsPath, 0o600);
  } catch {
    // Windows does not expose POSIX modes.
  }
  return { settingsPath, preCommand, postCommand, written: true };
}

export function currentSettings(options: InstallOptions = {}): Settings {
  const settingsPath = options.settingsPath
    ? path.resolve(options.settingsPath)
    : options.scope === 'global'
      ? path.join(os.homedir(), '.claude', 'settings.json')
      : path.join(process.cwd(), '.claude', 'settings.json');
  return fs.existsSync(settingsPath) ? readSettings(settingsPath) : {};
}

export function hookCommand(event: 'pre' | 'post'): string {
  const override = process.env.REINS_HOOK_COMMAND;
  if (override) return `${override} ${event}`;
  const moduleDir = path.dirname(fileURLToPath(import.meta.url));
  const bin = path.resolve(moduleDir, '..', 'bin', 'reins-hook.js');
  return [quotePart(process.execPath), quotePart(bin), event].join(' ');
}

function mergeHookEvent(existing: unknown, command: string): unknown[] {
  const list = Array.isArray(existing) ? existing : [];
  const preserved = list.filter((entry) => !isReinsEntry(entry));
  return [
    {
      hooks: [{ type: 'command', command }],
    },
    ...preserved,
  ];
}

function isReinsEntry(entry: unknown): boolean {
  if (!isRecord(entry)) return false;
  if (entry._reins) return true;
  const hooks = entry.hooks;
  if (!Array.isArray(hooks)) return false;
  return hooks.some((hook) => isRecord(hook) && typeof hook.command === 'string' && hook.command.includes('reins-hook'));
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

function quotePart(value: string): string {
  if (process.platform === 'win32') return `"${value.replace(/"/g, '\\"')}"`;
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}
