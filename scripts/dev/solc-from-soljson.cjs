#!/usr/bin/env -S node --disable-wasm-trap-handler
// Runs a `soljson.js` with the options that the verifier uses for solc.
//
// Before 0.4.0 there are no official solc binaries for Linux, only JavaScript builds, and the same is
// true for nightlies. To verify a contract compiled with 0.3.6, take
// `soljson-v0.3.6+commit.3fc68da5.js` from https://binaries.soliditylang.org/bin/ and check it
// against the SHA-256 in `list.json` there:
//
//     mkdir -p compilers/v0.3.6
//     cp soljson-v0.3.6+commit.3fc68da5.js compilers/v0.3.6/soljson.js
//     cp scripts/dev/solc-from-soljson.cjs compilers/v0.3.6/solc
//     evm-atlas verify-submission --solc compilers ..
//
// The directory of a nightly has its whole version, such as `v0.4.18-nightly.2017.10.4`.
//
// Needs Node 20.15 or 22.2 for the option in the first line. Without it, V8 reserves more memory
// addresses than the verifier allows, and builds with WebAssembly (since 0.6.2) do not start.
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

// The two outputs that the verifier asks for, and how solc and soljson call the code in them.
const OUTPUTS = {
  'bin-runtime,srcmap-runtime': { name: 'bin-runtime', key: 'runtimeBytecode', code: 'runtime code' },
  'bin,srcmap': { name: 'bin', key: 'bytecode', code: 'creation code' },
};

function readOptions(options) {
  let optimize = 0;
  let output;
  for (let i = 0; i < options.length; i++) {
    if (options[i] === '--optimize') {
      optimize = 1;
    } else if (options[i] === '--combined-json' && Object.hasOwn(OUTPUTS, options[i + 1])) {
      output = OUTPUTS[options[++i]];
    } else if (options[i] === '--optimize-runs' && options[i + 1] === RUNS) {
      i++;
    } else {
      fail(`not supported by this wrapper: ${options.slice(i).join(' ')}`);
    }
  }
  if (!output) {
    fail('not supported by this wrapper: no --combined-json');
  }
  return { optimize, ...output };
}

// Next to the path that was called, which can be a link to this file.
const compiler = require(path.join(path.dirname(path.resolve(process.argv[1])), 'soljson.js'));
// Since 0.5.0, the functions have other names.
const has = (name) => typeof compiler[`_${name}`] === 'function';
const version = compiler.cwrap(has('solidity_version') ? 'solidity_version' : 'version', 'string', [])();
const options = process.argv.slice(2);
if (options.join(' ') === '--version') {
  fs.writeFileSync(1, `Version: ${version}\n`);
  process.exit(0);
}
if (options.join(' ') === '--standard-json') {
  const name = ['solidity_compile', 'compileStandard'].find(has);
  if (!name) {
    fail(`--standard-json is not supported by soljson ${version}`);
  }
  // No callback that reads files: all sources have to be in the input.
  const compile = compiler.cwrap(name, 'string', ['string', 'number', 'number']);
  fs.writeFileSync(1, compile(fs.readFileSync(0, 'utf8'), 0, 0));
  process.exit(0);
}
const { optimize, name, key, code } = readOptions(options);
const source = fs.readFileSync(0, 'utf8');
const compile = compiler.cwrap('compileJSON', 'string', ['string', 'number']);
const output = JSON.parse(compile(source, optimize));
if (!output.contracts) {
  fail((output.errors || [output.error || 'no output']).join('\n'));
}
const contracts = {};
for (const [contract, artifact] of Object.entries(output.contracts)) {
  if (typeof artifact[key] !== 'string') {
    fail(`soljson ${version} does not return the ${code}`);
  }
  contracts[contract] = { [name]: artifact[key] };
}
fs.writeFileSync(1, JSON.stringify({ contracts, sourceList: ['<stdin>'], version }));
process.exit(0);
