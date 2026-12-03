import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { ActionEnvelope, ToolKind } from '../policy-engine/index.js';
import { hookEnvironment, sleepSync, type HookEnvironment } from './env.js';

export interface HookPayload {
  session_id?: string;
  transcript_path?: string;
  cwd?: string;
  permission_mode?: string;
  hook_event_name?: string;
  tool_name?: string;
  tool_input?: Record<string, unknown>;
  tool_use_id?: string;
  tool_response?: unknown;
  [key: string]: unknown;
}

const RETRYABLE = new Set(['EAGAIN', 'EWOULDBLOCK', 'EINTR']);

/** Read fd 0 directly. Never use /dev/stdin: it does not exist on Windows. */
export function readStdinSync(maxBytes: number): string {
  const chunks: Buffer[] = [];
  const chunk = Buffer.allocUnsafe(64 * 1024);
  let total = 0;
  let retries = 0;

  for (;;) {
    let read = 0;
    try {
      read = fs.readSync(0, chunk, 0, chunk.length, null);
    } catch (error) {
      const code = error && typeof error === 'object' && 'code' in error ? String((error as { code?: string }).code) : '';
      if (RETRYABLE.has(code) && retries < 50) {
        retries += 1;
        sleepSync(2);
        continue;
      }
      throw new Error(`stdin read failed${code ? ` (${code})` : ''}`);
    }
    if (read === 0) break;
    retries = 0;
    total += read;
    if (total > maxBytes) {
      throw new Error(`stdin exceeded the ${maxBytes}-byte safety limit`);
    }
    chunks.push(Buffer.from(chunk.subarray(0, read)));
  }

  const raw = Buffer.concat(chunks).toString('utf8').replace(/^\uFEFF/, '').trim();
  if (raw.length === 0) throw new Error('empty stdin');
  return raw;
}

export function parsePayload(raw: string): HookPayload {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('malformed JSON payload');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('payload must be a JSON object');
  }
  const payload = parsed as HookPayload;
  if (typeof payload.tool_name !== 'string' || payload.tool_name.trim() === '') {
    throw new Error('payload is missing tool_name');
  }
  if (payload.tool_input !== undefined && (typeof payload.tool_input !== 'object' || payload.tool_input === null || Array.isArray(payload.tool_input))) {
    throw new Error('payload.tool_input must be an object');
  }
  return payload;
}

export function readPayload(environment: HookEnvironment): HookPayload {
  return parsePayload(readStdinSync(environment.maxInputBytes));
}

export function toolKind(toolName: string): ToolKind {
  if (toolName.startsWith('mcp__')) return 'mcp';
  if (['Bash', 'Shell', 'PowerShell', 'Terminal', 'shell', 'bash'].includes(toolName)) return 'shell';
  if (['Write', 'Edit', 'MultiEdit', 'NotebookEdit', 'apply_patch'].includes(toolName)) return 'file.write';
  if (['Read', 'View'].includes(toolName)) return 'file.read';
  if (['WebFetch', 'WebSearch', 'Fetch'].includes(toolName)) return 'network';
  return 'other';
}

export function buildEnvelope(payload: HookPayload, environment: HookEnvironment): ActionEnvelope {
  const toolName = payload.tool_name ?? '';
  const input = payload.tool_input ?? {};
  const cwd = typeof payload.cwd === 'string' && payload.cwd.trim() !== '' ? path.resolve(payload.cwd) : environment.cwd;
  const kind = toolKind(toolName);
  const command = firstString(input, ['command', 'cmd', 'script']);
  const filePath = firstString(input, ['file_path', 'path', 'target_file', 'filename', 'destination']);
  const sensitivity = sensitivityHint(process.env.REINS_SENSITIVITY);

  return {
    schema: 'reins.action.v1',
    eventId: randomUUID(),
    ts: new Date().toISOString(),
    agent: {
      id: typeof payload.agent_id === 'string' ? payload.agent_id : 'claude-code',
      provider: 'claude-code',
      version: typeof payload.claude_version === 'string' ? payload.claude_version : undefined,
    },
    session: { id: payload.session_id },
    tool: {
      name: toolName,
      kind,
      useId: payload.tool_use_id,
    },
    action: {
      verb:
        kind === 'shell'
          ? 'exec'
          : kind === 'file.write'
            ? 'write'
            : kind === 'file.read'
              ? 'read'
              : kind === 'mcp'
                ? 'mcp.call'
                : 'use',
      command,
      path: filePath,
      cwd,
      args: input,
    },
    hints: {
      production: process.env.REINS_ENV === 'production' || process.env.REINS_ENV === 'sensitive',
      sensitivity,
    },
  };
}

export function payloadCwd(payload: HookPayload, environment: HookEnvironment): string {
  return typeof payload.cwd === 'string' && payload.cwd.trim() !== ''
    ? path.resolve(payload.cwd)
    : environment.cwd;
}

export function currentEnvironment(cwd?: string): HookEnvironment {
  const environment = hookEnvironment();
  return cwd ? { ...environment, cwd } : environment;
}

function firstString(input: Record<string, unknown>, keys: string[]): string | undefined {
  for (const key of keys) {
    const value = input[key];
    if (typeof value === 'string' && value.trim() !== '') return value;
  }
  return undefined;
}

function sensitivityHint(value: string | undefined): 'public' | 'internal' | 'confidential' | 'restricted' | undefined {
  if (value === 'public' || value === 'internal' || value === 'confidential' || value === 'restricted') return value;
  return undefined;
}
