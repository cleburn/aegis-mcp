#!/usr/bin/env node
/**
 * sync-server-json.mjs — keep server.json's version fields in lockstep with package.json.
 *
 * package.json is the single source of truth for the version. This copies that
 * version into the MCP registry manifest (server.json): the top-level `version`
 * and the `version` of the npm package entry. It runs automatically from the
 * npm "version" lifecycle hook (see package.json), so `npm version <patch|minor|major>`
 * updates server.json and stages it into the same version commit — the registry
 * manifest can never silently drift from the published npm version.
 *
 * Usage:
 *   node scripts/sync-server-json.mjs           Write: sync server.json to package.json's version.
 *   node scripts/sync-server-json.mjs --check   Verify only: exit 1 if out of sync (no write).
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const pkgPath = join(root, 'package.json');
const serverPath = join(root, 'server.json');

const check = process.argv.includes('--check');

const pkg = JSON.parse(readFileSync(pkgPath, 'utf-8'));
const server = JSON.parse(readFileSync(serverPath, 'utf-8'));

const target = pkg.version;
const drift = [];

if (server.version !== target) {
  drift.push(`  version: ${server.version} -> ${target}`);
  server.version = target;
}

let matchedPackage = false;
for (const p of server.packages ?? []) {
  if (p.identifier === pkg.name) {
    matchedPackage = true;
    if (p.version !== target) {
      drift.push(`  packages["${p.identifier}"].version: ${p.version} -> ${target}`);
      p.version = target;
    }
  }
}

if ((server.packages ?? []).length > 0 && !matchedPackage) {
  // The manifest lists packages but none match the npm package name — likely a
  // rename. Surface it loudly rather than silently leaving a package un-synced.
  console.warn(
    `[sync-server-json] WARNING: no package entry with identifier "${pkg.name}" found in server.json. ` +
    `Package versions were NOT synced. Check that server.json's packages[].identifier matches package.json "name".`
  );
}

if (drift.length === 0) {
  console.log(`[sync-server-json] server.json already at ${target} — no change.`);
  process.exit(0);
}

if (check) {
  console.error(`[sync-server-json] DRIFT: server.json does not match package.json (${target}):`);
  console.error(drift.join('\n'));
  console.error(`Run \`npm run sync:server-json\` to fix.`);
  process.exit(1);
}

writeFileSync(serverPath, JSON.stringify(server, null, 2) + '\n', 'utf-8');
console.log(`[sync-server-json] Synced server.json to ${target}:`);
console.log(drift.join('\n'));
