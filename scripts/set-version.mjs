#!/usr/bin/env node
// Set one version on every package and on the dependency ranges between them.
//
//   node scripts/set-version.mjs 0.2.0           write the version, then refresh package-lock.json
//   node scripts/set-version.mjs 0.2.0 --no-lock write the version only
//   node scripts/set-version.mjs --check 0.2.0   change nothing; exit 1 unless everything is already at 0.2.0
//
// A leading "v" is accepted, so a git tag can be passed as it is (v0.2.0).
import { readFileSync, writeFileSync } from 'node:fs';
import { execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const check = args.includes('--check');
const noLock = args.includes('--no-lock');
const version = (args.find((a) => !a.startsWith('--')) || '').replace(/^v/, '');

if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) {
  console.error('usage: node scripts/set-version.mjs [--check] [--no-lock] <version>   e.g. 0.2.0 or v0.2.0-rc.1');
  process.exit(2);
}

const read = (file) => JSON.parse(readFileSync(file, 'utf8'));
const files = read(join(root, 'package.json')).workspaces.map((dir) => join(root, dir, 'package.json'));
const packages = files.map((file) => ({ file, json: read(file) }));
const names = new Set(packages.map((p) => p.json.name));
const range = `^${version}`;
const problems = [];
let changed = 0;

for (const { file, json } of packages) {
  let dirty = false;
  if (json.version !== version) {
    problems.push(`${json.name}: version is ${json.version}, expected ${version}`);
    json.version = version;
    dirty = true;
  }
  for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
    for (const dep of Object.keys(json[field] || {})) {
      if (names.has(dep) && json[field][dep] !== range) {
        problems.push(`${json.name}: ${field}.${dep} is ${json[field][dep]}, expected ${range}`);
        json[field][dep] = range;
        dirty = true;
      }
    }
  }
  if (dirty && !check) {
    writeFileSync(file, JSON.stringify(json, null, 2) + '\n');
    changed++;
  }
}

if (check) {
  if (problems.length) {
    console.error(`Version check failed for ${version}:\n  ${problems.join('\n  ')}`);
    console.error(`Run: node scripts/set-version.mjs ${version}`);
    process.exit(1);
  }
  console.log(`All ${packages.length} packages are at ${version}.`);
} else {
  console.log(`${version}: updated ${changed} of ${packages.length} package.json files.`);
  if (changed && !noLock) {
    // The lockfile records workspace versions and ranges; `npm ci` refuses a stale one.
    execSync('npm install --package-lock-only --ignore-scripts', { cwd: root, stdio: 'inherit' });
  }
}
