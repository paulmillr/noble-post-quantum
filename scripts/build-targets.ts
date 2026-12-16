import { toWasm, type CompilerOpts } from '@awasm/compiler/codegen.js';
import type { Module } from '@awasm/compiler/module.js';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { genFalconModule } from '../src/modules/falcon.ts';
import { genMlDsa } from '../src/modules/ml-dsa.ts';
import { genMlKem } from '../src/modules/ml-kem.ts';
import { genSlhSha2 } from '../src/modules/slh-sha2.ts';
import { genSlhShake } from '../src/modules/slh-shake.ts';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const TARGETS_DIR = join(ROOT, 'src', 'targets');

type TargetEntry = {
  name: string;
  build: () => Module<any, any>;
  threads?: boolean;
  compilerOpts?: CompilerOpts;
};

const MODULES: TargetEntry[] = [
  { name: 'ml-kem', build: genMlKem },
  { name: 'ml-dsa', build: genMlDsa },
  { name: 'slh-sha2', build: genSlhSha2, threads: true },
  { name: 'slh-shake', build: genSlhShake, threads: true },
  { name: 'falcon', build: genFalconModule, compilerOpts: { deterministicNaN: false } },
];

const HEADER = '// WARNING: This file is auto-generated. Any changes will be lost.\n';

/** Convert @awasm/compiler's JS wrapper + d.ts signature into strict isolatedDeclarations TS. */
function wrapAsTs(modFn: string, modFnType: string): string {
  const sigMatch = modFnType.match(/export default function (\w+)\(_imports\?: any, pool\?: any\): (\{[\s\S]*\});/);
  if (!sigMatch) throw new Error('Failed to parse generated modFnType signature');
  const [, fnName, retType] = sigMatch;

  let src = modFn
    .replace('function init_module(_imports = {}, pool){', 'function init_module(_imports: any = {}, pool?: any): any {\n  void pool;')
    .replace('const workers = [];', 'const workers: any[] = [];')
    .replace('let _poolId;', 'let _poolId: number | undefined;')
    .replace('(cmd, mask)=>{', '(cmd: any, mask: any) => {')
    .replace('instance.exports._worker_notify(', '(instance.exports as any)._worker_notify(')
    .replace('instance.exports._worker_online(', '(instance.exports as any)._worker_online(')
    .replace('function initWorkers(limit = 32) {', 'function initWorkers(limit: number = 32): any {')
    .replace('typeof globalThis.process !== \'undefined\' && +globalThis.process.env.AWASM_WORKERS', 'typeof (globalThis as any).process !== \'undefined\' && +(globalThis as any).process.env.AWASM_WORKERS')
    .replace('initWorker = () => {', 'initWorker = (): any => {')
    .replace("await import('node:worker_threads')", "await import(/* @vite-ignore */ 'node:' + 'worker_threads')")
    .replace('const _importsEmbed = {env: {}};', 'const _importsEmbed: Record<string, any> = { env: {} };')
    .replace('const _exports = instance.exports;', 'const _exports: any = instance.exports;')
    .replace('let _cache;', 'let _cache: any;')
    .replace(
      `export default function ${fnName}(_imports = {}, pool){`,
      `export default function ${fnName}(_imports: any = {}, pool?: any): ${retType} {`
    );

  // Also avoid implicit-any parameter warnings
  src = src
    .replace(/char => char\.charCodeAt\(0\)/g, '(char: string) => char.charCodeAt(0)');

  return HEADER + src;
}

function emitTarget(dir: string, name: string, mod: Module<any, any>, opts: CompilerOpts) {
  const out = toWasm(mod, {
    useSIMD: true,
    reuseModule: true,
    ...opts,
  });
  mkdirSync(dir, { recursive: true });
  rmSync(join(dir, `${name}.js`), { force: true });
  rmSync(join(dir, `${name}.d.ts`), { force: true });
  writeFileSync(join(dir, `${name}.ts`), wrapAsTs(out.modFn, out.modFnType));
  console.log(`Built ${dir.replace(ROOT + '/', '')}/${name}.ts (${out.raw.length} B wasm)`);
}

for (const entry of MODULES) {
  const mod = entry.build();
  emitTarget(join(TARGETS_DIR, 'wasm'), entry.name, mod, {
    useThreads: false,
    ...entry.compilerOpts,
  });
  if (entry.threads) {
    emitTarget(join(TARGETS_DIR, 'wasm_threads'), entry.name, mod.clone(), {
      useThreads: true,
      ...entry.compilerOpts,
    });
  }
}
