#!/usr/bin/env node
// Verify what each package would publish: package.json, README.md, LICENSE and files under src/.
// Also checks that every path named by main / types / exports is in the tarball.
import { execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const packed = JSON.parse(execSync('npm pack --dry-run --json --workspaces', { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] }));
const required = ['package.json', 'README.md', 'LICENSE'];
let failed = false;

for (const pkg of packed) {
  const files = pkg.files.map((f) => f.path.replace(/\\/g, '/'));
  const manifest = JSON.parse(execSync(`npm pkg get main types exports -w ${pkg.name}`, { cwd: root, encoding: 'utf8' }))[pkg.name];
  const entries = [manifest.main, manifest.types, ...Object.values(manifest.exports['.'])].map((p) => p.replace(/^\.\//, ''));
  const problems = [
    ...required.filter((f) => !files.includes(f)).map((f) => `missing ${f}`),
    ...entries.filter((f) => !files.includes(f)).map((f) => `entry point ${f} is not packed`),
    ...files.filter((f) => !required.includes(f) && !f.startsWith('src/')).map((f) => `unexpected ${f}`),
  ];
  console.log(`${pkg.name}@${pkg.version}  ${files.length} files, ${pkg.size} bytes packed`);
  for (const f of files) console.log(`  ${f}`);
  for (const p of problems) console.error(`  ERROR: ${p}`);
  if (problems.length) failed = true;
}
if (packed.length !== 4) { console.error(`ERROR: expected 4 packages, packed ${packed.length}`); failed = true; }
process.exit(failed ? 1 : 0);
