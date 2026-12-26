#!/usr/bin/env node
// Runs an old `soljson.js` with the options that the verifier uses for solc before 0.4.11.
//
// Before 0.4.0 there are no official solc binaries for Linux, only JavaScript builds. To verify a
// contract compiled with 0.3.6, take `soljson-v0.3.6+commit.3fc68da5.js` from
// https://binaries.soliditylang.org/bin/ and check it against the SHA-256 in `list.json` there:
//
//     mkdir -p compilers/v0.3.6
//     cp soljson-v0.3.6+commit.3fc68da5.js compilers/v0.3.6/soljson.js
//     cp scripts/dev/solc-from-soljson.cjs compilers/v0.3.6/solc
//     evm-atlas verify-submission --solc compilers ..
//
// 0.1.1 and 0.1.2 do not return the runtime code, so they cannot be used.
'use strict';
const fs = require('fs');
const path = require('path');

function fail(message) {
  fs.writeSync(2, message + '\n');
  process.exit(1);
}

// The JavaScript builds have no parameter for the number of runs. They always use this one.
const RUNS = '200';

function readOptions(options) {
  let optimize = 0;
  for (let i = 0; i < options.length; i++) {
    if (options[i] === '--optimize') {
      optimize = 1;
    } else if (options[i] === '--combined-json' && options[i + 1] === 'bin-runtime,srcmap-runtime') {
      i++;
    } else if (options[i] === '--optimize-runs' && options[i + 1] === RUNS) {
      i++;
    } else {
      fail(`not supported by this wrapper: ${options.slice(i).join(' ')}`);
    }
  }
  return optimize;
}

// Next to the path that was called, which can be a link to this file.
const compiler = require(path.join(path.dirname(path.resolve(process.argv[1])), 'soljson.js'));
const version = compiler.cwrap('version', 'string', [])();
const options = process.argv.slice(2);
if (options.join(' ') === '--version') {
  fs.writeFileSync(1, `Version: ${version}\n`);
  process.exit(0);
}
const optimize = readOptions(options);
const source = fs.readFileSync(0, 'utf8');
const compile = compiler.cwrap('compileJSON', 'string', ['string', 'number']);
const output = JSON.parse(compile(source, optimize));
if (!output.contracts) {
  fail((output.errors || [output.error || 'no output']).join('\n'));
}
const contracts = {};
for (const [name, contract] of Object.entries(output.contracts)) {
  if (typeof contract.runtimeBytecode !== 'string') {
    fail(`soljson ${version} does not return the runtime code`);
  }
  contracts[name] = { 'bin-runtime': contract.runtimeBytecode };
}
fs.writeFileSync(1, JSON.stringify({ contracts, sourceList: ['<stdin>'], version }));
process.exit(0);
