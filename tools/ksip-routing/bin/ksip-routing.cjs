#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { WASI } = require('node:wasi');

async function main() {
  const wasi = new WASI({
    version: 'preview1',
    args: ['ksip-routing', ...process.argv.slice(2)],
    env: {},
    preopens: { '.': process.cwd() },
    returnOnExit: true,
  });
  const bytes = fs.readFileSync(path.join(__dirname, 'ksip-routing.wasm'));
  const module = await WebAssembly.compile(bytes);
  const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
  process.exitCode = wasi.start(instance);
}

main().catch(error => {
  console.error(`ksip-routing: ${error.message}`);
  process.exitCode = 1;
});
