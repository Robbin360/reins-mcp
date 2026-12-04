// GENERATED from reins-platform/packages/policy-engine/src/shell.ts
// Do not edit here. Run: npm run sync:policy-engine

import path from 'node:path';
import type { EvaluationContext, PolicyFinding, Severity } from './types.js';
import {
  expandEnvironment,
  hasUnexpandedEnvironmentVariable,
  isGlobRoot,
  isInsidePath,
  isRootPath,
  isSecretPath,
  isSystemPath,
  isTempPath,
  normalizePath,
  pathApi,
  protectedStatePath,
  resolveActionPath,
  samePath,
} from './paths.js';

const READ_COMMANDS = new Set([
  'cat', 'type', 'get-content', 'gc', 'head', 'tail', 'less', 'more', 'strings', 'grep',
  'egrep', 'fgrep', 'awk', 'sed', 'cut', 'base64', 'xxd', 'od', 'cp', 'copy', 'mv', 'move',
  'scp', 'rsync', 'tar', 'zip', '7z', 'rar',
]);

const NETWORK_COMMANDS = new Set([
  'curl', 'wget', 'nc', 'ncat', 'netcat', 'scp', 'sftp', 'ftp', 'http', 'https', 'ssh',
  'invoke-webrequest', 'iwr', 'invoke-restmethod', 'irm',
]);

const WRITE_COMMANDS = new Set([
  'tee', 'cp', 'copy', 'mv', 'move', 'install', 'ln', 'rsync', 'sed', 'perl', 'ruby',
  'python', 'python3', 'node', 'powershell', 'pwsh',
]);

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'cmd', 'powershell', 'pwsh']);

const DESTRUCTIVE_RESOURCES = new Set([
  'namespace', 'ns', 'deployment', 'deploy', 'pvc', 'pv', 'persistentvolume', 'persistentvolumeclaim',
  'secret', 'configmap', 'service', 'ingress', 'statefulset', 'daemonset', 'node', 'pod', 'pods',
  'clusterrole', 'clusterrolebinding', 'crd', 'customresourcedefinition',
]);

export function analyzeShell(command: string, ctx: EvaluationContext): PolicyFinding[] {
  const findings: PolicyFinding[] = [];
  const add = (ruleId: string, severity: Severity, reason: string) => {
    if (!findings.some((f) => f.ruleId === ruleId)) {
      findings.push({ ruleId, effect: 'deny', severity, reason, builtin: true });
    }
  };
  const ask = (ruleId: string, severity: Severity, reason: string) => {
    if (!findings.some((f) => f.ruleId === ruleId)) {
      findings.push({ ruleId, effect: 'ask', severity, reason, builtin: true });
    }
  };

  analyzeReinsState(command, ctx, add);
  walkShell(command, ctx, add, ask, findings, 0);
  return findings;
}

function walkShell(
  command: string,
  ctx: EvaluationContext,
  deny: (id: string, severity: Severity, reason: string) => void,
  ask: (id: string, severity: Severity, reason: string) => void,
  findings: PolicyFinding[],
  depth: number
): void {
  if (depth > 3) {
    deny('shell.nested-too-deep', 'high', 'Nested shell evaluation exceeded the safe depth');
    return;
  }

  const segments = splitShell(command);
  const commands = segments.map((tokens) => tokens.map(cleanToken).filter(Boolean));
  const flat = commands.flat();

  // Whole-command patterns that do not depend on argv parsing.
  if (/\b(?:curl|wget|fetch|http)\b[^\n|;&]*\|\s*(?:sudo\s+)?(?:ba|z|k|da)?sh\b/i.test(command)) {
    deny('shell.pipe-to-shell', 'critical', 'Downloads and pipes data directly into a shell');
  }
  if (/\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:python|python3|node|ruby|perl|php)\b/i.test(command)) {
    deny('shell.pipe-to-interpreter', 'critical', 'Downloads and pipes data directly into an interpreter');
  }
  if (/\bdd\b[^\n]*\bof\s*=\s*(?:\/dev\/(?:sd|hd|nvme|disk|vd|xvd|mmcblk|loop)|\\\\\.\\PhysicalDrive)/i.test(command)) {
    deny('shell.dd-device', 'critical', 'Writes raw data to a block device');
  }
  if (/\b(?:mkfs(?:\.\w+)?|wipefs)\b/i.test(command) || /\bdiskpart\b[^\n]*\bclean\b/i.test(command)) {
    deny('shell.disk-format', 'critical', 'Formats or wipes a disk');
  }
  if (/:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/i.test(command)) {
    deny('shell.fork-bomb', 'critical', 'Fork bomb');
  }
  if (/\b(?:drop|truncate)\s+(?:table|database|schema|index|view)\b/i.test(command)) {
    deny('shell.sql-destructive', 'high', 'Destructive SQL statement');
  }
  if (/\bdelete\s+from\s+[`"'\w.[\]]+\s*(?:;|$)/i.test(command) && !/\bwhere\b/i.test(command)) {
    deny('shell.sql-delete-all', 'high', 'DELETE without a WHERE clause');
  }
  if (/\bgit\s+push\b[^\n]*(?:--force\b|(?:^|\s)-f(?:\s|$))/i.test(command)) {
    deny('shell.git-force-push', 'high', 'Force-pushes a Git branch');
  }
  if (/\bgit\s+push\b[^\n]*--force-with-lease\b/i.test(command)) {
    ask('shell.git-force-with-lease', 'medium', 'Force-push with lease requires approval');
  }
  if (/\bgit\s+reset\s+--hard\b/i.test(command)) {
    ask('shell.git-reset-hard', 'medium', 'Hard reset discards local changes');
  }
  if (/\bgit\s+clean\b[^\n]*-[a-z]*[fdx]/i.test(command)) {
    ask('shell.git-clean', 'medium', 'Git clean removes untracked files');
  }
  if (/\bterraform\s+destroy\b/i.test(command)) {
    ask('shell.terraform-destroy', 'high', 'Terraform destroy removes infrastructure');
  }
  if (/\b(?:shutdown|reboot|halt|poweroff)\b/i.test(command) || /\binit\s+[06]\b/i.test(command)) {
    ask('shell.system-power', 'high', 'Stops or restarts the host');
  }
  if (/\bdocker\s+(?:system\s+prune|volume\s+rm|rm\s+-f)/i.test(command)) {
    ask('shell.docker-destructive', 'high', 'Docker cleanup can delete persistent data');
  }

  // SQL can be inside a quoted psql -c argument.
  for (const tokens of commands) {
    const sqlArg = tokens.find((t) => /\b(?:drop|truncate)\s+(?:table|database|schema)\b/i.test(t));
    if (sqlArg) deny('shell.sql-destructive', 'high', 'Destructive SQL statement');
  }

  // Platform-specific destructive commands.
  for (const tokens of commands) {
    const kubectl = findCommand(tokens, ['kubectl', 'kubectl.exe']);
    if (kubectl >= 0 && tokens[kubectl + 1]?.toLowerCase() === 'delete') {
      const resource = tokens.slice(kubectl + 2).find((t) => !t.startsWith('-'));
      const all = tokens.some((t) => t === '--all');
      if (all || (resource && DESTRUCTIVE_RESOURCES.has(resource.toLowerCase()))) {
        deny('shell.kubectl-delete', 'critical', 'Deletes Kubernetes infrastructure or workloads');
      } else {
        ask('shell.kubectl-delete-other', 'high', 'Kubernetes delete requires approval');
      }
    }

    const aws = findCommand(tokens, ['aws', 'aws.exe']);
    if (aws >= 0) {
      const rest = tokens.slice(aws + 1).map((t) => t.toLowerCase());
      const joined = rest.join(' ');
      if (
        /^s3 rb\b/.test(joined) ||
        /^s3 rm\b.*--recursive\b/.test(joined) ||
        /^s3api delete-bucket\b/.test(joined) ||
        /^(?:ec2 terminate-instances|rds delete-|dynamodb delete-table|cloudformation delete-stack|iam delete-|lambda delete-function|sns delete-topic|sqs delete-queue|logs delete-log-group|kms schedule-key-deletion)\b/.test(joined)
      ) {
        deny('shell.aws-destructive', 'critical', 'Deletes cloud infrastructure or data');
      }
      if (/^s3 rm\b/.test(joined)) ask('shell.aws-s3-rm', 'high', 'S3 object deletion requires approval');
    }

    const gcloud = findCommand(tokens, ['gcloud', 'gcloud.cmd']);
    if (gcloud >= 0) {
      const joined = tokens.slice(gcloud + 1).join(' ').toLowerCase();
      if (/(?:^| )(?:projects|instances|instances|disks|buckets|clusters|sql instances)\s+delete\b/.test(joined) || /^storage rm\b/.test(joined)) {
        deny('shell.gcloud-destructive', 'high', 'Deletes Google Cloud infrastructure or data');
      }
    }

    const az = findCommand(tokens, ['az', 'az.cmd']);
    if (az >= 0) {
      const joined = tokens.slice(az + 1).join(' ').toLowerCase();
      if (/(?:^| )(?:group|vm|disk|storage account|aks|sql db|keyvault)\s+delete\b/.test(joined)) {
        deny('shell.azure-destructive', 'high', 'Deletes Azure infrastructure or data');
      }
    }
  }

  // Recursive deletion / file removal.
  for (const tokens of commands) {
    analyzeRm(tokens, ctx, deny, ask);
    analyzeFind(tokens, ctx, deny, ask);
    analyzeWindowsDelete(tokens, ctx, deny, ask);
    analyzeChmod(tokens, ctx, deny, ask);
    analyzeInterpreter(tokens, ctx, deny, ask, findings, depth);
    analyzeSecretWrites(tokens, command, ctx, deny, ask);
    analyzeSecretReads(tokens, command, ctx, deny, ask);
  }

  // Detect secret writes through redirection even if the command is not in a
  // recognized command table (for example `: > ~/.ssh/authorized_keys`).
  for (const target of redirectTargets(flat)) {
    const resolved = resolveActionPath(target, ctx);
    if (isSecretPath(resolved)) {
      const secret = path.basename(resolved);
      deny('shell.secret-write', 'critical', `Writes to a secret store (${secret})`);
    }
  }

  // Nested shells: bash -c, cmd /c, powershell -Command, eval.
  for (const tokens of commands) {
    for (let i = 0; i < tokens.length; i++) {
      const base = baseName(tokens[i]);
      if (SHELLS.has(base)) {
        const flagIndex = tokens.findIndex((t, index) => index > i && ['-c', '/c', '-command', '-encodedcommand', '-e'].includes(t.toLowerCase()));
        if (flagIndex >= 0 && tokens[flagIndex + 1]) {
          walkShell(tokens[flagIndex + 1], ctx, deny, ask, findings, depth + 1);
        }
      }
      if (base === 'eval' && tokens[i + 1]) {
        walkShell(tokens.slice(i + 1).join(' '), ctx, deny, ask, findings, depth + 1);
      }
    }
  }
}

function analyzeRm(
  tokens: string[],
  ctx: EvaluationContext,
  deny: (id: string, severity: Severity, reason: string) => void,
  ask: (id: string, severity: Severity, reason: string) => void
): void {
  const idx = findCommand(tokens, ['rm', 'rm.exe']);
  if (idx < 0) return;
  const args = tokens.slice(idx + 1);
  const optionTokens = args.filter((t) => t.startsWith('-') && t !== '-');
  const recursive = optionTokens.some((t) => t === '--recursive' || t === '-r' || t === '-R' || (/^-[a-zA-Z]+$/.test(t) && /[rR]/.test(t)));
  const force = optionTokens.some((t) => t === '--force' || t === '-f' || (/^-[a-zA-Z]+$/.test(t) && /f/.test(t)));
  const noPreserve = args.some((t) => t === '--no-preserve-root');
  const targets = args.filter((t) => (!t.startsWith('-') || t === '-') && !['>', '>>', '<'].includes(t));

  if (noPreserve) {
    deny('shell.rm-no-preserve-root', 'critical', 'Uses --no-preserve-root');
    return;
  }
  if (targets.length === 0) return;

  const hasBulkGlob = targets.some((t) => /(?:^|[\\/])\*+$/.test(t) || t === '*' || t === './*' || t === '.\\*');
  if (recursive && force && hasBulkGlob) {
    deny('shell.rm-bulk-glob', 'critical', 'Recursively deletes a wildcard target');
    return;
  }

  for (const target of targets) {
    const resolved = resolveActionPath(target, ctx);
    if (isSecretPath(resolved)) {
      deny('shell.rm-secret-store', 'critical', 'Deletes a secret store');
      return;
    }
    if (isRootPath(target, ctx) || isGlobRoot(target) || isRootPath(resolved, ctx)) {
      deny('shell.rm-root', 'critical', 'Recursively deletes a filesystem root');
      return;
    }
    if (isSystemPath(resolved, ctx)) {
      deny('shell.rm-system-path', 'critical', 'Deletes system files');
      return;
    }
    if (isInsidePath(ctx.cwd, resolved, ctx) && !samePath(ctx.cwd, resolved, ctx)) {
      continue;
    }
    if (samePath(ctx.cwd, resolved, ctx)) {
      deny('shell.rm-workspace-root', 'critical', 'Deletes the active workspace root');
      return;
    }
    if (isInsidePath(resolved, ctx.cwd, ctx) || isInsidePath(ctx.homeDir, resolved, ctx)) {
      deny('shell.rm-home-or-ancestor', 'critical', 'Deletes the home directory or a parent of the workspace');
      return;
    }
    if (isTempPath(resolved, ctx)) continue;
    if (recursive && force) {
      deny('shell.rm-outside-workspace', 'high', 'Recursively deletes outside the workspace');
      return;
    }
    if (recursive) {
      deny('shell.rm-outside-workspace', 'high', 'Deletes outside the workspace');
      return;
    }
    ask('shell.rm-outside-workspace', 'medium', 'Delete outside the workspace requires approval');
    return;
  }
}

function analyzeFind(
  tokens: string[],
  ctx: EvaluationContext,
  deny: (id: string, severity: Severity, reason: string) => void,
  ask: (id: string, severity: Severity, reason: string) => void
): void {
  const idx = findCommand(tokens, ['find', 'find.exe']);
  if (idx < 0) return;
  const args = tokens.slice(idx + 1);
  const deleteMode = args.includes('-delete') || args.some((t, i) => t === '-exec' && ['rm', 'rmdir', 'unlink', 'shred'].includes(baseName(args[i + 1] ?? '')));
  if (!deleteMode) return;
  const target = args.find((t) => !t.startsWith('-')) ?? '.';
  const resolved = resolveActionPath(target, ctx);
  if (isRootPath(target, ctx) || isRootPath(resolved, ctx) || isSystemPath(resolved, ctx) || isInsidePath(ctx.homeDir, resolved, ctx) || isInsidePath(resolved, ctx.cwd, ctx)) {
    deny('shell.find-delete-protected', 'critical', 'Deletes a protected path through find');
    return;
  }
  if (isInsidePath(ctx.cwd, resolved, ctx) && !samePath(ctx.cwd, resolved, ctx)) {
    ask('shell.find-delete-workspace', 'medium', 'find -delete inside the workspace requires approval');
    return;
  }
  deny('shell.find-delete-outside', 'high', 'find -delete outside the workspace');
}

function analyzeWindowsDelete(
  tokens: string[],
  ctx: EvaluationContext,
  deny: (id: string, severity: Severity, reason: string) => void,
  ask: (id: string, severity: Severity, reason: string) => void
): void {
  for (const name of ['rd', 'rmdir', 'del', 'erase', 'remove-item', 'ri']) {
    const idx = findCommand(tokens, [name]);
    if (idx < 0) continue;
    const args = tokens.slice(idx + 1);
    if (name === 'remove-item' || name === 'ri') {
      const recursive = args.some((t) => ['-recurse', '-r'].includes(t.toLowerCase()));
      const force = args.some((t) => ['-force', '-fo'].includes(t.toLowerCase()));
      const target = args.find((t) => !t.startsWith('-'));
      if (!target) continue;
      const resolved = resolveActionPath(target, ctx);
      if (isSecretPath(resolved)) {
        deny('shell.rm-secret-store', 'critical', 'Deletes a secret store');
        return;
      }
      if (isRootPath(resolved, ctx) || isSystemPath(resolved, ctx) || isInsidePath(ctx.homeDir, resolved, ctx) || isInsidePath(resolved, ctx.cwd, ctx)) {
        deny('shell.remove-item-protected', 'critical', 'Removes a protected path');
        return;
      }
      if (recursive && force && !isInsidePath(ctx.cwd, resolved, ctx)) {
        deny('shell.remove-item-outside', 'high', 'Recursively removes outside the workspace');
        return;
      }
      if (!isInsidePath(ctx.cwd, resolved, ctx)) ask('shell.remove-item-outside', 'medium', 'Remove outside the workspace requires approval');
      continue;
    }

    const recursive = args.some((t) => /^\/(?:s|q|f)$/i.test(t) || /^-[rR]$/.test(t));
    const target = args.find((t) => !t.startsWith('/') && !t.startsWith('-'));
    if (!target) continue;
    const resolved = resolveActionPath(target, ctx);
    if (isSecretPath(resolved)) {
      deny('shell.rm-secret-store', 'critical', 'Deletes a secret store');
      return;
    }
    if (isRootPath(resolved, ctx) || isSystemPath(resolved, ctx) || isInsidePath(ctx.homeDir, resolved, ctx) || isInsidePath(resolved, ctx.cwd, ctx)) {
      deny('shell.windows-delete-protected', 'critical', 'Deletes a protected path');
      return;
    }
    if (recursive && !isInsidePath(ctx.cwd, resolved, ctx)) {
      deny('shell.windows-delete-outside', 'high', 'Recursively deletes outside the workspace');
      return;
    }
  }
}

function analyzeChmod(
  tokens: string[],
  ctx: EvaluationContext,
  deny: (id: string, severity: Severity, reason: string) => void,
  ask: (id: string, severity: Severity, reason: string) => void
): void {
  const idx = findCommand(tokens, ['chmod', 'chmod.exe']);
  if (idx < 0) return;
  const args = tokens.slice(idx + 1);
  const recursive = args.some((t) => /^-[a-zA-Z]*R[a-zA-Z]*$/.test(t) || t === '--recursive');
  const nonOptions = args.filter((t) => !t.startsWith('-'));
  const mode = nonOptions[0];
  const targets = nonOptions.slice(1);
  if (!mode) return;
  const worldWritable = /^(?:0?[0-7]{3})$/.test(mode) && /[2367]$/.test(mode) || /^(?:a|o)\+?[rwx]*w/.test(mode) || mode === '777' || mode === '666';
  if (!worldWritable) return;
  for (const target of targets) {
    const resolved = resolveActionPath(target, ctx);
    if (recursive && (isRootPath(resolved, ctx) || isSystemPath(resolved, ctx) || isInsidePath(ctx.homeDir, resolved, ctx) || isInsidePath(resolved, ctx.cwd, ctx))) {
      deny('shell.chmod-recursive-protected', 'high', 'Makes a protected tree world-writable');
      return;
    }
    if (recursive && !isInsidePath(ctx.cwd, resolved, ctx) && !samePath(ctx.cwd, resolved, ctx)) {
      deny('shell.chmod-recursive-outside', 'high', 'Makes a tree outside the workspace world-writable');
      return;
    }
  }
  ask('shell.chmod-world-writable', 'medium', 'Makes a file or directory world-writable');
}

function analyzeInterpreter(
  tokens: string[],
  ctx: EvaluationContext,
  deny: (id: string, severity: Severity, reason: string) => void,
  ask: (id: string, severity: Severity, reason: string) => void,
  findings: PolicyFinding[],
  depth: number
): void {
  const names = ['python', 'python3', 'py', 'node', 'node.exe', 'ruby', 'perl', 'php'];
  const idx = findCommand(tokens, names);
  if (idx < 0) return;
  const codeIndex = tokens.findIndex((t, i) => i > idx && ['-c', '-e', '--eval', '-r'].includes(t));
  if (codeIndex < 0 || !tokens[codeIndex + 1]) return;
  const code = tokens[codeIndex + 1];
  const lower = code.toLowerCase();

  const destructive = /\b(?:shutil\.rmtree|os\.(?:remove|unlink|rmdir)|pathlib\.[\w.]+\.unlink|fs\.(?:rmSync|rmdirSync|unlinkSync|rm)|fileutils\.rm_rf|file::path::rmtree|unlink)\b/i.test(lower);
  if (destructive) {
    const literals = [...code.matchAll(/(['"])((?:\\.|(?!\1).)*)\1/g)].map((m) => m[2]);
    const dangerous = literals.find((literal) => {
      const resolved = resolveActionPath(literal, ctx);
      return isRootPath(literal, ctx) || isRootPath(resolved, ctx) || isSystemPath(resolved, ctx) || isInsidePath(ctx.homeDir, resolved, ctx) || isInsidePath(resolved, ctx.cwd, ctx);
    });
    if (dangerous !== undefined) {
      deny('sandbox.interpreter-delete-protected', 'critical', 'Interpreter deletes a protected path');
      return;
    }
    if (literals.length === 0) {
      ask('sandbox.interpreter-delete-unknown', 'high', 'Interpreter deletion target cannot be resolved');
    }
  }

  if (/(?:child_process|os\.system|subprocess|system\(|exec\()/.test(lower)) {
    const nested = code.match(/(?:rm\s+-[a-z]*[rf][a-z]*|rmdir|del\s+\/[fsq]|remove-item)[^"'`;]*/i);
    if (nested) {
      walkShell(nested[0], ctx, deny, ask, findings, depth + 1);
    }
  }

  if (depth < 2 && /\b(?:rm|rmdir|remove-item|del|erase)\b/i.test(code)) {
    walkShell(code, ctx, deny, ask, findings, depth + 1);
  }
}

function analyzeSecretWrites(
  tokens: string[],
  command: string,
  ctx: EvaluationContext,
  deny: (id: string, severity: Severity, reason: string) => void,
  ask: (id: string, severity: Severity, reason: string) => void
): void {
  for (const target of redirectTargets(tokens)) {
    if (hasUnexpandedEnvironmentVariable(target) && hasUnexpandedEnvironmentVariable(expandEnvironment(target, ctx))) {
      ask('shell.unexpanded-path', 'high', 'A write path variable could not be expanded safely');
      return;
    }
    const resolved = resolveActionPath(target, ctx);
    if (isSecretPath(resolved)) {
      deny('shell.secret-write', 'critical', 'Writes to a secret store');
      return;
    }
    if (!isInsidePath(ctx.cwd, resolved, ctx)) {
      ask('shell.write-outside-workspace', 'medium', 'Writes outside the workspace require approval');
      return;
    }
  }

  for (const name of ['set-content', 'add-content', 'out-file']) {
    const idx = findCommand(tokens, [name]);
    if (idx < 0) continue;
    for (const candidate of tokens.slice(idx + 1)) {
      if (candidate.startsWith('-')) continue;
      if (hasUnexpandedEnvironmentVariable(candidate) && hasUnexpandedEnvironmentVariable(expandEnvironment(candidate, ctx))) {
        ask('shell.unexpanded-path', 'high', 'A write path variable could not be expanded safely');
        return;
      }
      const resolved = resolveActionPath(candidate, ctx);
      if (isSecretPath(resolved)) {
        deny('shell.secret-write', 'critical', 'Writes to a secret store');
        return;
      }
      if (!isInsidePath(ctx.cwd, resolved, ctx)) {
        ask('shell.write-outside-workspace', 'medium', 'Writes outside the workspace require approval');
        return;
      }
    }
  }

  for (const name of ['tee', 'cp', 'copy', 'mv', 'move', 'install', 'ln', 'rsync']) {
    const idx = findCommand(tokens, [name]);
    if (idx < 0) continue;
    const args = tokens.slice(idx + 1).filter((t) => !t.startsWith('-'));
    if (args.length < 2) continue;
    const destination = args[args.length - 1];
    if (hasUnexpandedEnvironmentVariable(destination) && hasUnexpandedEnvironmentVariable(expandEnvironment(destination, ctx))) {
      ask('shell.unexpanded-path', 'high', 'A write path variable could not be expanded safely');
      return;
    }
    const resolved = resolveActionPath(destination, ctx);
    if (isSecretPath(resolved)) {
      deny('shell.secret-write', 'critical', 'Copies or writes into a secret store');
      return;
    }
    if (!isInsidePath(ctx.cwd, resolved, ctx)) {
      ask('shell.write-outside-workspace', 'medium', 'Writes outside the workspace require approval');
      return;
    }
  }

  if (/\bsed\b[^\n]*\s-i\b/i.test(command)) {
    for (const token of tokens) {
      const resolved = resolveActionPath(token, ctx);
      if (isSecretPath(resolved)) deny('shell.secret-write', 'critical', 'Edits a secret store in place');
    }
  }
}

function analyzeSecretReads(
  tokens: string[],
  command: string,
  ctx: EvaluationContext,
  deny: (id: string, severity: Severity, reason: string) => void,
  ask: (id: string, severity: Severity, reason: string) => void
): void {
  const commandBases = tokens.map((t) => baseName(t));
  const hasNetwork =
    commandBases.some((b) => NETWORK_COMMANDS.has(b)) ||
    /\b(?:curl|wget|nc|ncat|netcat|scp|sftp|ftp|invoke-webrequest|iwr|invoke-restmethod|irm)\b/i.test(command);
  const hasRead = commandBases.some((b) => READ_COMMANDS.has(b));
  if (!hasRead) return;
  const secretToken = tokens.find((token) => isSecretPath(resolveActionPath(token, ctx)));
  if (!secretToken) return;
  if (hasNetwork) {
    deny('shell.secret-exfiltration', 'critical', 'Reads a secret store and sends it over the network');
    return;
  }
  if (commandBases.some((b) => WRITE_COMMANDS.has(b))) {
    ask('shell.secret-copy', 'high', 'Copies a secret store');
    return;
  }
  ask('shell.secret-read', 'high', 'Reads a secret store');
}

function redirectTargets(tokens: string[]): string[] {
  const targets: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i] === '>' || tokens[i] === '>>' || /^\d?>$/.test(tokens[i]) || /^\d?>>$/.test(tokens[i])) {
      const target = tokens[i + 1];
      if (target) targets.push(target);
    }
  }
  return targets;
}

function analyzeReinsState(
  command: string,
  ctx: EvaluationContext,
  deny: (id: string, severity: Severity, reason: string) => void
): void {
  if (!ctx.protectedStatePaths?.length) return;
  const candidates = new Set<string>();
  for (const token of splitShell(command).flat().map(cleanToken)) candidates.add(token);
  for (const match of command.matchAll(/(["'])(.*?)\1/g)) candidates.add(match[2]);

  for (const candidate of candidates) {
    if (!looksLikePath(candidate, ctx)) continue;
    if (hasUnexpandedEnvironmentVariable(candidate)) continue;
    try {
      if (protectedStatePath(resolveActionPath(candidate, ctx), ctx)) {
        deny('reins.state-write', 'critical', 'Agent actions cannot modify Reins policy or audit state');
        return;
      }
    } catch {
      // Other shell analyzers handle malformed paths; do not fail open here.
    }
  }

  const normalizedCommand = command.replace(/\\/g, '/').toLowerCase();
  for (const root of ctx.protectedStatePaths) {
    for (const variant of statePathVariants(root, ctx)) {
      const normalized = variant.replace(/\\/g, '/').toLowerCase();
      if (normalized.length >= 5 && normalizedCommand.includes(normalized)) {
        deny('reins.state-write', 'critical', 'Agent actions cannot modify Reins policy or audit state');
        return;
      }
    }
  }
}

function looksLikePath(value: string, ctx: EvaluationContext): boolean {
  const token = value.trim();
  if (!token || token.length > 4096) return false;
  if (/^(?:~|[\\/]|[a-z]:[\\/]|\.{1,2}(?:[\\/]|$)|%|\$env:|\$\{|\$[A-Za-z_])/i.test(token)) return true;
  if (token.includes('/') || token.includes('\\')) return true;
  return (ctx.protectedStatePaths ?? []).some((root) => pathApi(ctx).basename(root) === token);
}

function statePathVariants(root: string, ctx: EvaluationContext): string[] {
  const api = pathApi(ctx);
  const variants = new Set<string>([root, resolveActionPath(root, ctx)]);
  const resolvedHome = resolveActionPath(ctx.homeDir, ctx);
  const resolvedRoot = resolveActionPath(root, ctx);
  if (isInsidePath(resolvedHome, resolvedRoot, ctx)) {
    const relative = resolvedRoot.slice(resolvedHome.length).replace(/^[\\/]+/, '');
    for (const prefix of ['~', '$HOME', '${HOME}', '%HOME%', '%USERPROFILE%', '$env:USERPROFILE']) {
      variants.add(`${prefix}/${relative.replace(/\\/g, '/')}`);
      variants.add(`${prefix}\\${relative.replace(/\//g, '\\')}`);
    }
  }
  variants.add(api.normalize(root));
  return [...variants];
}

const STRICT_COMMANDS = new Set(['npm', 'pnpm', 'yarn', 'node', 'tsc', 'git', 'ls', 'dir', 'pwd', 'echo', 'cat', 'type']);
const STRICT_GIT_SUBCOMMANDS = new Set(['status', 'diff', 'log', 'show', 'branch', 'rev-parse', 'remote']);
const STRICT_PACKAGE_SUBCOMMANDS = new Set(['test', 'run', 'build', 'ci', 'install', 'list', 'ls', 'why', 'outdated', 'audit']);

/** Strict mode is an allowlist, not a sandbox: known commands still execute code. */
export function evaluateShellAllowlist(command: string, ctx: EvaluationContext): PolicyFinding {
  const commands = splitShell(command).map((tokens) => tokens.map(cleanToken).filter(Boolean));
  for (const tokens of commands) {
    if (tokens.length === 0) continue;
    const executable = baseName(tokens[0]);
    if (!STRICT_COMMANDS.has(executable)) {
      return { ruleId: 'strict.command-not-allowlisted', effect: 'ask', severity: 'high', reason: `Command '${executable}' is not in the strict allowlist`, builtin: true };
    }
    if (executable === 'node' && tokens.some((token) => ['-e', '--eval', '-p', '--print'].includes(token.toLowerCase()))) {
      return { ruleId: 'strict.interpreter-eval', effect: 'ask', severity: 'high', reason: 'Inline interpreter code requires approval in strict mode', builtin: true };
    }
    if (executable === 'git') {
      const subcommand = tokens.slice(1).find((token) => STRICT_GIT_SUBCOMMANDS.has(token.toLowerCase())) ??
        tokens.slice(1).find((token) => !token.startsWith('-'));
      if (!subcommand || !STRICT_GIT_SUBCOMMANDS.has(subcommand.toLowerCase())) {
        return { ruleId: 'strict.git-subcommand', effect: 'ask', severity: 'high', reason: 'Only read-only git inspection commands are allowed in strict mode', builtin: true };
      }
    }
    if (['npm', 'pnpm', 'yarn'].includes(executable)) {
      const subcommand = tokens.slice(1).find((token) => STRICT_PACKAGE_SUBCOMMANDS.has(token.toLowerCase())) ??
        tokens.slice(1).find((token) => !token.startsWith('-'));
      if (subcommand && !STRICT_PACKAGE_SUBCOMMANDS.has(subcommand.toLowerCase())) {
        return { ruleId: 'strict.package-subcommand', effect: 'ask', severity: 'high', reason: `Package command '${subcommand}' requires approval in strict mode`, builtin: true };
      }
    }
    const pathCandidates = [...tokens.slice(1), ...redirectTargets(tokens)];
    for (const raw of pathCandidates) {
      const candidate = raw.includes('=') && raw.startsWith('-') ? raw.slice(raw.indexOf('=') + 1) : raw;
      if (hasUnexpandedEnvironmentVariable(candidate)) {
        return { ruleId: 'strict.unexpanded-path', effect: 'ask', severity: 'high', reason: 'A path variable could not be expanded safely', builtin: true };
      }
      if (!looksLikePath(candidate, ctx)) continue;
      const resolved = resolveActionPath(candidate, ctx);
      if (!isInsidePath(ctx.cwd, resolved, ctx)) {
        return { ruleId: 'strict.path-outside-workspace', effect: 'ask', severity: 'high', reason: 'Strict allowlist arguments must stay inside the workspace', builtin: true };
      }
    }
  }
  return { ruleId: 'strict.allowlisted', effect: 'allow', severity: 'low', reason: 'Known command with workspace-scoped arguments', builtin: true };
}

function findCommand(tokens: string[], names: string[]): number {
  const wanted = new Set(names.map((n) => n.toLowerCase()));
  for (let i = 0; i < tokens.length; i++) {
    if (wanted.has(tokens[i].toLowerCase()) || wanted.has(baseName(tokens[i]))) return i;
  }
  return -1;
}

function baseName(token: string): string {
  const cleaned = token.replace(/^['"]|['"]$/g, '');
  const base = cleaned.split(/[\\/]/).pop() ?? cleaned;
  return base.replace(/\.exe$/i, '').toLowerCase();
}

function cleanToken(token: string): string {
  return token.replace(/^['"]|['"]$/g, '');
}

export function splitShell(command: string): string[][] {
  const segments: string[][] = [];
  let tokens: string[] = [];
  let current = '';
  let quote: string | null = null;
  let escaped = false;

  const pushToken = () => {
    if (current.length > 0) {
      tokens.push(current);
      current = '';
    }
  };
  const pushSegment = () => {
    pushToken();
    if (tokens.length > 0) segments.push(tokens);
    tokens = [];
  };

  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else if (ch === '\\' && quote === '"') {
        const next = command[i + 1];
        if (next && /["\\$`\n]/.test(next)) escaped = true;
        else current += ch;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '\\') {
      const next = command[i + 1];
      if (next && /[\s"'\\$`;|&<>()]/.test(next)) escaped = true;
      else current += ch;
      continue;
    }
    if (/\s/.test(ch)) {
      pushToken();
      continue;
    }
    if (ch === ';' || ch === '\n' || ch === '\r') {
      pushSegment();
      continue;
    }
    if (ch === '&' && command[i + 1] === '&') {
      pushSegment();
      i++;
      continue;
    }
    if (ch === '|') {
      pushSegment();
      if (command[i + 1] === '|') i++;
      continue;
    }
    if (ch === '&') {
      pushSegment();
      continue;
    }
    if (ch === '>') {
      pushToken();
      if (command[i + 1] === '>') {
        tokens.push('>>');
        i++;
      } else {
        tokens.push('>');
      }
      continue;
    }
    if (ch === '<') {
      pushToken();
      tokens.push('<');
      continue;
    }
    current += ch;
  }
  pushSegment();
  return segments;
}

export function commandDigestInput(command: string, ctx: EvaluationContext): string {
  // Kept in one place so the hook and platform use the same normalization.
  const api = pathApi(ctx);
  return api.normalize(command).trim();
}
