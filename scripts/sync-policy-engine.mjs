#!/usr/bin/env node
/**
 * Copy the canonical engine from the sibling reins-platform checkout into this
 * package. reins-mcp stays installable on its own; the lock file records the
 * exact source revision used for this generated copy.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const platformRoot = path.resolve(process.env.REINS_PLATFORM_DIR ?? path.join(repoRoot, '..', 'reins-platform'));
const sourceDir = path.join(platformRoot, 'packages', 'policy-engine', 'src');
const targetDir = path.join(repoRoot, 'src', 'policy-engine');

if (!fs.existsSync(sourceDir)) {
  console.error(`policy engine source not found: ${sourceDir}`);
  process.exit(2);
}

const files = [];
function copyDirectory(from, to, prefix = '') {
  fs.mkdirSync(to, { recursive: true });
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const relative = path.posix.join(prefix, entry.name);
    const source = path.join(from, entry.name);
    const destination = path.join(to, entry.name);
    if (entry.isDirectory()) {
      copyDirectory(source, destination, relative);
      continue;
    }
    if (!entry.isFile() || !entry.name.endsWith('.ts')) continue;
    // Normalize line endings so SOURCE.json hashes and generated files are
    // identical on Windows, macOS, and Linux checkouts.
    const content = fs.readFileSync(source, 'utf8').replace(/\r\n/g, '\n');
    const header = `// GENERATED from reins-platform/packages/policy-engine/src/${relative}\n// Do not edit here. Run: npm run sync:policy-engine\n\n`;
    fs.writeFileSync(destination, header + content);
    files.push({ path: relative, sha256: createHash('sha256').update(content, 'utf8').digest('hex') });
  }
}

fs.rmSync(targetDir, { recursive: true, force: true });
copyDirectory(sourceDir, targetDir);
files.sort((a, b) => a.path.localeCompare(b.path));

let sourceCommit = 'unknown';
try {
  sourceCommit = execFileSync('git', ['-C', platformRoot, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
} catch {
  // A source checkout without git metadata still produces a valid copy.
}

fs.writeFileSync(
  path.join(targetDir, 'SOURCE.json'),
  `${JSON.stringify({ package: '@reins/policy-engine', sourceCommit, files }, null, 2)}\n`
);

console.log(`synced ${files.length} files from ${sourceDir}`);
console.log(`source commit: ${sourceCommit}`);
