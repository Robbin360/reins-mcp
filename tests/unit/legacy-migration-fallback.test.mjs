import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { resolveReinsHome } from '../../build/hook/env.js';

test('a failed legacy rename keeps ~/.reins, creates no ~/.remand, and warns', async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'reins-migration-fallback-'));
  const home = path.join(root, 'home');
  const legacy = path.join(home, '.reins');
  const canonical = path.join(home, '.remand');
  fs.mkdirSync(legacy, { recursive: true });
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));

  const originalRename = fs.renameSync;
  const originalError = console.error;
  const messages = [];
  console.error = (message) => { messages.push(String(message)); };
  fs.renameSync = () => {
    throw Object.assign(new Error('simulated rename EBUSY'), { code: 'EBUSY' });
  };

  let chosen;
  try {
    chosen = resolveReinsHome(home);
  } finally {
    fs.renameSync = originalRename;
    console.error = originalError;
  }

  assert.equal(chosen, legacy);
  assert.equal(fs.existsSync(canonical), false);
  assert.ok(
    messages.some((message) => message.includes('migration failed, using ~/.reins; retry on next run')),
    `missing fallback warning: ${JSON.stringify(messages)}`
  );
});