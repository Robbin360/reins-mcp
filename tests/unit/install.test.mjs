import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { hardenWindowsAcl } from '../../build/hook/acl.js';
import { hookCommand, installHook, uninstallHook } from '../../build/hook/install.js';

function commandEntry(command, matcher) {
  return {
    ...(matcher ? { matcher } : {}),
    hooks: [{ type: 'command', command }],
  };
}

function tempSettings(t, initial) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'reins-install-test-'));
  const settingsPath = path.join(root, '.claude', 'settings.json');
  if (initial !== undefined) {
    fs.mkdirSync(path.dirname(settingsPath), { recursive: true });
    fs.writeFileSync(settingsPath, `${JSON.stringify(initial, null, 2)}\n`);
  }
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return { root, settingsPath };
}

function readSettings(settingsPath) {
  return JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
}

function isReinsEntry(entry) {
  return Boolean(entry?._reins) || entry?.hooks?.some((hook) => hook.command?.includes('reins-hook'));
}

test('installed commands explicitly select claude-code and respect the command override', (t) => {
  const previousOverride = process.env.REINS_HOOK_COMMAND;
  t.after(() => {
    if (previousOverride === undefined) delete process.env.REINS_HOOK_COMMAND;
    else process.env.REINS_HOOK_COMMAND = previousOverride;
  });
  delete process.env.REINS_HOOK_COMMAND;

  const { settingsPath } = tempSettings(t);
  const result = installHook({ settingsPath });
  const settings = readSettings(settingsPath);
  for (const [event, command] of [
    ['PreToolUse', result.preCommand],
    ['PostToolUse', result.postCommand],
  ]) {
    assert.match(command, /(?:^|\s)--client claude-code(?:\s|$)/);
    assert.equal(settings.hooks[event][0].hooks[0].command, command);
  }

  process.env.REINS_HOOK_COMMAND = 'custom dispatcher --verbose';
  assert.equal(hookCommand('pre'), 'custom dispatcher --verbose pre --client claude-code');
  assert.equal(hookCommand('post'), 'custom dispatcher --verbose post --client claude-code');
});

test('installing twice preserves unrelated entries and leaves one Reins entry per event', (t) => {
  const keepPreBefore = commandEntry('pre-before', 'Bash');
  const keepPreAfter = commandEntry('pre-after', 'Read');
  const keepPost = commandEntry('post-other', 'Bash');
  const keepSession = commandEntry('session-other');
  const initial = {
    statusLine: { type: 'command', command: 'status-other' },
    hooks: {
      PreToolUse: [
        keepPreBefore,
        commandEntry('old-reins-hook pre'),
        keepPreAfter,
        { _reins: true, hooks: [{ type: 'command', command: 'custom-old-command' }] },
      ],
      PostToolUse: [keepPost],
      SessionStart: [keepSession],
    },
  };
  const { settingsPath } = tempSettings(t, initial);

  installHook({ settingsPath });
  installHook({ settingsPath });

  const settings = readSettings(settingsPath);
  assert.deepEqual(settings.statusLine, initial.statusLine);
  assert.deepEqual(settings.hooks.SessionStart, [keepSession]);
  assert.deepEqual(settings.hooks.PreToolUse.slice(1), [keepPreBefore, keepPreAfter]);
  assert.deepEqual(settings.hooks.PostToolUse.slice(1), [keepPost]);
  assert.equal(settings.hooks.PreToolUse.filter(isReinsEntry).length, 1);
  assert.equal(settings.hooks.PostToolUse.filter(isReinsEntry).length, 1);
});

test('uninstall removes only Reins entries and preserves unrelated settings and ordering', (t) => {
  const keepPreBefore = commandEntry('pre-before', 'Bash');
  const keepPreAfter = commandEntry('pre-after', 'Read');
  const keepPost = commandEntry('post-other', 'Bash');
  const keepSession = commandEntry('session-other');
  const initial = {
    statusLine: { type: 'command', command: 'status-other' },
    hooks: {
      PreToolUse: [
        keepPreBefore,
        commandEntry('legacy-reins-hook pre'),
        keepPreAfter,
        { _reins: true, hooks: [{ type: 'command', command: 'custom-command pre --client claude-code' }] },
      ],
      PostToolUse: [commandEntry('another-reins-hook post'), keepPost],
      SessionStart: [keepSession],
    },
  };
  const { settingsPath } = tempSettings(t, initial);

  const removed = uninstallHook({ settingsPath });
  assert.deepEqual(removed, { settingsPath, written: true, removedPre: 2, removedPost: 1 });

  const settings = readSettings(settingsPath);
  assert.deepEqual(settings.statusLine, initial.statusLine);
  assert.deepEqual(settings.hooks.PreToolUse, [keepPreBefore, keepPreAfter]);
  assert.deepEqual(settings.hooks.PostToolUse, [keepPost]);
  assert.deepEqual(settings.hooks.SessionStart, [keepSession]);

  const afterFirstUninstall = fs.readFileSync(settingsPath, 'utf8');
  assert.deepEqual(uninstallHook({ settingsPath }), {
    settingsPath,
    written: false,
    removedPre: 0,
    removedPost: 0,
  });
  assert.equal(fs.readFileSync(settingsPath, 'utf8'), afterFirstUninstall);
});

test('uninstalling missing settings is a no-op and does not create the file', (t) => {
  const { root, settingsPath } = tempSettings(t);
  assert.deepEqual(uninstallHook({ settingsPath }), {
    settingsPath,
    written: false,
    removedPre: 0,
    removedPost: 0,
  });
  assert.equal(fs.existsSync(settingsPath), false);
  assert.equal(fs.existsSync(path.dirname(settingsPath)), false);
  assert.deepEqual(fs.readdirSync(root), []);
});

test('uninstall refuses to overwrite invalid JSON', (t) => {
  const { settingsPath } = tempSettings(t);
  fs.mkdirSync(path.dirname(settingsPath), { recursive: true });
  const invalid = '{ invalid json\n';
  fs.writeFileSync(settingsPath, invalid);

  assert.throws(() => uninstallHook({ settingsPath }), /refusing to overwrite an invalid settings file/);
  assert.equal(fs.readFileSync(settingsPath, 'utf8'), invalid);
});

test('Windows ACL hardening uses icacls argument arrays without a shell command string', () => {
  const target = 'C:\\reins test\\policies.json';
  const calls = [];
  const result = hardenWindowsAcl([target], {
    platform: 'win32',
    runner(command, args) {
      calls.push({ command, args });
      return { status: 0, signal: null, stdout: '', stderr: '' };
    },
  });

  assert.deepEqual(result, { ok: true, errors: [] });
  assert.equal(calls.length, 3);
  assert.ok(calls.every((call) => call.command === 'icacls' && Array.isArray(call.args)));
  assert.deepEqual(calls[0].args, [target, '/inheritance:r']);
  assert.deepEqual(calls[1].args.slice(0, 2), [target, '/grant:r']);
  assert.match(calls[1].args[2], /^.+:\(F\)$/);
  assert.deepEqual(calls[2].args, [target, '/grant:r', 'SYSTEM:(F)']);
});

test('Windows ACL hardening is a no-op on other platforms', () => {
  let called = false;
  const result = hardenWindowsAcl(['/tmp/policies.json'], {
    platform: 'linux',
    runner() {
      called = true;
      throw new Error('must not invoke icacls');
    },
  });
  assert.deepEqual(result, { ok: true, errors: [] });
  assert.equal(called, false);
});
