'use strict';
/**
 * Resolve project paths from xcore.json.
 *
 * The Node modules used to reach the repository root by counting directories
 * (`path.join(__dirname, '..', '..', ...)`). That made the directory depth part
 * of the API: move modules/ one level and every scanner silently looks in the
 * wrong place. The manifest is the single source of truth instead, shared with
 * Python (xchat/paths.py) and the Rust launcher.
 */
const fs = require('fs');
const path = require('path');

function findRoot(start) {
  let dir = path.resolve(start);
  for (;;) {
    if (fs.existsSync(path.join(dir, 'xcore.json'))) return dir;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  // Legacy fallback: modules/ used to sit directly under the root.
  return path.resolve(__dirname, '..', '..');
}

const ROOT = process.env.XCORE_ROOT
  ? path.resolve(process.env.XCORE_ROOT)
  : findRoot(__dirname);

let manifest = {};
try {
  manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'xcore.json'), 'utf8').replace(/^\uFEFF/, ''));
} catch (err) {
  // A broken manifest falls back to the defaults below, which mirror it.
  manifest = {};
}

function resolvePath(key, fallback) {
  const declared = (manifest.paths && manifest.paths[key]) || fallback;
  return path.join(ROOT, declared);
}

module.exports = {
  ROOT,
  rules: resolvePath('rules', path.join('core', 'rules', 'rules.json')),
  fingerprints: resolvePath('fingerprints', path.join('core', 'rules', 'fingerprints')),
  modules: resolvePath('modules', path.join('core', 'modules')),
  temp: resolvePath('temp', path.join('sandbox', 'var', 'temp')),
  output: resolvePath('output', path.join('sandbox', 'var', 'output')),
};
