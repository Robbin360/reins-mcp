import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';

export interface WindowsAclResult {
  ok: boolean;
  errors: string[];
}

export type WindowsAclRunner = (command: string, args: string[]) => SpawnSyncReturns<string>;

export interface WindowsAclOptions {
  platform?: NodeJS.Platform;
  runner?: WindowsAclRunner;
}

/**
 * Restricts ACLs on the supplied files or directories. This is intended for
 * explicit installation/maintenance flows, never the hook evaluation path.
 */
export function hardenWindowsAcl(paths: string[], options: WindowsAclOptions = {}): WindowsAclResult {
  const platform = options.platform ?? process.platform;
  if (platform !== 'win32' || paths.length === 0) return { ok: true, errors: [] };

  const runner = options.runner ?? runProcess;
  const identity = currentWindowsIdentity();
  const errors: string[] = [];

  for (const target of paths) {
    // Removing inherited ACEs prevents broad parent-directory grants from
    // silently applying to Reins state. Existing explicit ACEs are retained.
    const inheritanceError = invokeIcacls(runner, [target, '/inheritance:r']);
    if (inheritanceError) {
      errors.push(`${target}: ${inheritanceError}`);
      continue;
    }

    // Each principal is a separate argv value, so names containing spaces do
    // not need shell quoting. /grant:r only replaces these principals' ACEs.
    const isDirectory = fs.existsSync(target) && fs.statSync(target).isDirectory();
    const permission = isDirectory ? '(OI)(CI)(F)' : '(F)';
    const grants = [identity, 'SYSTEM'];
    for (const principal of grants) {
      const grantError = invokeIcacls(runner, [target, '/grant:r', `${principal}:${permission}`]);
      if (grantError) {
        errors.push(`${target}: ${grantError}`);
        break;
      }
    }
  }

  return { ok: errors.length === 0, errors };
}

function runProcess(command: string, args: string[]): SpawnSyncReturns<string> {
  return spawnSync(command, args, {
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
  });
}

function currentWindowsIdentity(): string {
  const domain = process.env.USERDOMAIN;
  const username = process.env.USERNAME;
  return domain && username ? `${domain}\\${username}` : os.userInfo().username;
}

function invokeIcacls(runner: WindowsAclRunner, args: string[]): string | undefined {
  let result: SpawnSyncReturns<string>;
  try {
    result = runner('icacls', args);
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
  if (result.error) return result.error.message;
  if (result.status === 0) return undefined;
  const detail = (result.stderr || result.stdout || '').trim();
  const status = result.status === null ? `signal ${result.signal ?? 'unknown'}` : `exit code ${result.status}`;
  return `icacls failed with ${status}${detail ? `: ${detail}` : ''}`;
}
