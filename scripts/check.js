import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const folders = ['bin', 'protocol', 'clearance', 'publication', 'intake', 'proof', 'scripts'];
let parsed = 0;
for (const folder of folders) {
  for (const entry of readdirSync(folder, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith('.js')) continue;
    const result = spawnSync(process.execPath, ['--check', join(folder, entry.name)], { stdio: 'inherit' });
    if (result.status !== 0) throw new Error('JavaScript 语法检查失败');
    parsed++;
  }
}
const json = file => JSON.parse(readFileSync(file, 'utf8'));
const pkg = json('package.json');
const lock = json('package-lock.json');
const version = readFileSync('.node-version', 'utf8').trim();
if (pkg.engines.node !== version || lock.packages[''].engines.node !== version ||
  lock.packages[''].name !== pkg.name || Object.keys(lock.packages).length !== 1) {
  throw new Error('离线运行时和依赖锁不一致');
}
process.stdout.write(JSON.stringify({ runtime: version, parsed }) + '\n');
