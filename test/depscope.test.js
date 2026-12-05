'use strict';
// Offline tests. Run with: npm test
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const BIN = path.join(__dirname, '..', 'bin', 'depscope.js');
const lib = require(BIN);

function project(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'depscope-'));
  for (const [name, content] of Object.entries(files)) {
    const p = path.join(dir, name);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, typeof content === 'string' ? content : JSON.stringify(content));
  }
  return dir;
}

const OFFLINE = { audit: false, outdated: false };
const verdicts = (r) => Object.fromEntries(r.packages.map((p) => [p.name, p.verdict]));
const run = (args) => spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8' });

test('import, require, dynamic import and subpath imports count as used', () => {
  const dir = project({
    'package.json': { dependencies: { a: '1', b: '1', c: '1', d: '1', unused: '1' } },
    'src/x.js': "const a = require('a'); const b = await import('b'); import c from 'c/sub'; export * from 'd';",
  });
  assert.deepEqual(verdicts(lib.analyze(dir, OFFLINE)), { a: 'keep', b: 'keep', c: 'keep', d: 'keep', unused: 'remove' });
});

test('similar names are not confused', () => {
  const dir = project({
    'package.json': { dependencies: { react: '1', 'react-dom': '1' } },
    'a.js': "import x from 'react-dom';",
  });
  const v = verdicts(lib.analyze(dir, OFFLINE));
  assert.equal(v['react-dom'], 'keep');
  assert.equal(v.react, 'remove');
});

test('scoped packages are found by their scope and name', () => {
  const dir = project({
    'package.json': { dependencies: { '@scope/pkg': '1' } },
    'a.ts': "import { x } from '@scope/pkg/deep';",
  });
  assert.equal(verdicts(lib.analyze(dir, OFFLINE))['@scope/pkg'], 'keep');
});

test('npm scripts keep the tools they run', () => {
  const dir = project({
    'package.json': { scripts: { lint: 'eslint .', build: 'tsc -p .' }, devDependencies: { eslint: '8', typescript: '5' } },
    'a.js': '',
  });
  assert.deepEqual(verdicts(lib.analyze(dir, OFFLINE)), { eslint: 'keep', typescript: 'keep' });
});

test('config files keep plugins that are only named there', () => {
  const dir = project({
    'package.json': { devDependencies: { 'eslint-plugin-import': '2', 'babel-preset-env': '1' } },
    '.eslintrc.json': { plugins: ['import'] },
    'babel.config.js': "module.exports = { presets: ['babel-preset-env'] };",
  });
  assert.deepEqual(verdicts(lib.analyze(dir, OFFLINE)), { 'eslint-plugin-import': 'keep', 'babel-preset-env': 'keep' });
});

test('tool-like packages with no evidence get Review, not Remove', () => {
  const dir = project({
    'package.json': { devDependencies: { 'postcss-nested': '1', 'some-loader': '1', 'plain-lib': '1' } },
    'a.js': '',
  });
  const v = verdicts(lib.analyze(dir, OFFLINE));
  assert.equal(v['postcss-nested'], 'review');
  assert.equal(v['some-loader'], 'review');
  assert.equal(v['plain-lib'], 'remove');
});

test('@types packages follow the package they describe', () => {
  const dir = project({
    'package.json': { dependencies: { lodash: '4', express: '4' }, devDependencies: { '@types/lodash': '4', '@types/express': '4' } },
    'a.ts': "import _ from 'lodash';",
  });
  const v = verdicts(lib.analyze(dir, OFFLINE));
  assert.equal(v['@types/lodash'], 'keep');
  assert.equal(v['@types/express'], 'remove');
});

test('missing imports: finds real ones, ignores builtins, relative paths, aliases', () => {
  const dir = project({
    'package.json': { dependencies: {} },
    'tsconfig.json': '{ "compilerOptions": { "baseUrl": "src", "paths": { "@/*": ["*"] } } }',
    'src/utils/helper.ts': '',
    'src/a.ts': [
      "import fs from 'fs'; import p from 'node:path'; import u from 'fs/promises';",
      "import l from './local'; import h from 'utils/helper'; import t from '@/thing';",
      "import real from 'axios'; const s = require('@scope/real');",
    ].join('\n'),
  });
  assert.deepEqual(lib.analyze(dir, OFFLINE).missing.map((m) => m.name).sort(), ['@scope/real', 'axios']);
});

test('imports inside comments, strings and fixture folders are not missing packages', () => {
  const dir = project({
    'package.json': { dependencies: {} },
    'a.js': [
      "// const x = require('in-line-comment');",
      "/* import y from 'in-block-comment'; */",
      "const fixture = \"const z = require('in-string');\";",
      "const url = 'http://example.com'; require('real-one');",
    ].join('\n'),
    'test/fixtures/b.js': "require('in-fixture');",
  });
  assert.deepEqual(lib.analyze(dir, OFFLINE).missing.map((m) => m.name), ['real-one']);
});

test('script problems: missing files, placeholder test, bad main', () => {
  const dir = project({
    'package.json': { main: 'nope.js', scripts: { start: 'node server.js', test: 'echo "Error: no test specified" && exit 1' } },
  });
  const text = lib.analyze(dir, OFFLINE).scriptIssues.map((s) => s.text).join('\n');
  assert.match(text, /server\.js, which does not exist/);
  assert.match(text, /placeholder/);
  assert.match(text, /"main" points to nope\.js/);
});

test('audit without a lockfile says it could not run (never "0 vulnerabilities")', () => {
  const dir = project({ 'package.json': { dependencies: { a: '1' } } });
  const r = lib.analyze(dir, { audit: true, outdated: false });
  assert.equal(r.checks.audit.status, 'failed');
  assert.match(r.checks.audit.note, /package-lock\.json/);
});

test('plan: removing an unused package suppresses its own upgrade step', () => {
  const dir = project({ 'package.json': { dependencies: { gone: '1' } }, 'a.js': '' });
  const r = lib.analyze(dir, OFFLINE);
  r.packages[0].bump = 'major';
  r.packages[0].latest = '9.0.0';
  assert.deepEqual(lib.buildPlan(r).map((s) => s.id), ['remove']);
});

test('helpers: bumpType and specToPkg', () => {
  assert.equal(lib.bumpType('1.2.3', '2.0.0'), 'major');
  assert.equal(lib.bumpType('1.2.3', '1.3.0'), 'minor');
  assert.equal(lib.bumpType('1.2.3', '1.2.9'), 'patch');
  assert.equal(lib.bumpType('0.2.0', '0.3.0'), 'major');
  const none = new Set();
  assert.equal(lib.specToPkg('@a/b/c', none), '@a/b');
  assert.equal(lib.specToPkg('lodash/fp', none), 'lodash');
  assert.equal(lib.specToPkg('./x', none), null);
  assert.equal(lib.specToPkg('node:fs', none), null);
  assert.equal(lib.specToPkg('https://x.y', none), null);
});

test('HTML report escapes hostile package names', () => {
  const dir = project({
    'package.json': { name: '<img src=x onerror=alert(1)>', dependencies: { '"><script>alert(1)</script>': '1' } },
    'a.js': '',
  });
  const r = lib.analyze(dir, OFFLINE);
  const html = lib.renderHTML(r, lib.buildPlan(r), lib.score(r));
  assert.ok(!html.includes('<script>alert(1)'));
  assert.ok(!html.includes('<img src=x'));
});

// ---- CLI behaviour -------------------------------------------------------

test('CLI: --version, --help and exit code 2 for bad input', () => {
  assert.match(run(['--version']).stdout, /^\d+\.\d+\.\d+/);
  assert.match(run(['--help']).stdout, /Usage/);
  assert.equal(run(['--nope']).status, 2);
  assert.equal(run(['/definitely/not/a/folder']).status, 2);
  assert.equal(run([project({ 'readme.txt': 'x' })]).status, 2);
  assert.equal(run([project({ 'package.json': '{ broken' })]).status, 2);
  assert.equal(run(['.', '--fail-on', 'bogus']).status, 2);
});

test('CLI: --json output, report file, and untouched project', () => {
  const dir = project({ 'package.json': { name: 'demo', dependencies: { lodash: '4' } }, 'a.js': "require('axios')" });
  const out = path.join(dir, 'custom.html');
  const before = fs.readFileSync(path.join(dir, 'package.json'), 'utf8');
  const r = run([dir, '--json', '--no-audit', '--no-outdated', '--out', out]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(JSON.parse(r.stdout).project.name, 'demo');
  assert.ok(fs.readFileSync(out, 'utf8').startsWith('<!doctype html>'));
  assert.equal(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'), before);
});

test('CLI: --fail-on trips with exit 1 and stays 0 otherwise', () => {
  const dirty = project({ 'package.json': { dependencies: { lodash: '4' } }, 'a.js': '' });
  const clean = project({ 'package.json': { dependencies: { lodash: '4' } }, 'a.js': "require('lodash')" });
  const flags = ['--no-audit', '--no-outdated', '--no-html'];
  assert.equal(run([dirty, ...flags, '--fail-on', 'unused']).status, 1);
  assert.equal(run([clean, ...flags, '--fail-on', 'unused']).status, 0);
  assert.equal(run([dirty, ...flags]).status, 0);
});
