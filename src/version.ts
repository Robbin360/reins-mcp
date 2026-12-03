import { readFileSync } from 'node:fs';

let cached: string | undefined;

export function appVersion(): string {
  if (!cached) {
    cached = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version as string;
  }
  return cached;
}
