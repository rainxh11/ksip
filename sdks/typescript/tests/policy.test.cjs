const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const { execFileSync } = require('node:child_process');

const esbuild = '/opt/ksip/node_modules/.bin/esbuild';
const output = '/tmp/ksip-policy-test.js';
execFileSync(esbuild, ['/src/example/policy.ts', '--bundle', '--format=iife', '--platform=neutral', '--target=es2020', `--outfile=${output}`]);
const sandbox = {};
vm.runInNewContext(fs.readFileSync(output, 'utf8'), sandbox, { timeout: 1000 });
const base = Object.freeze({ method: 'OPTIONS', uri: 'sip:100@sip.lab.invalid', source: '127.0.0.1:5060', listener: 'lab', transport: 'udp', revision: '18446744073709551615', transactionId: null, generation: '9007199254740993', stateSchema: 1 });
const route = (fields) => JSON.parse(JSON.stringify(sandbox.ksipRoute({ ...base, ...fields })));

test('standalone script registers a route function without Node globals', () => {
  assert.equal(typeof sandbox.ksipRoute, 'function');
  assert.equal(sandbox.require, undefined);
  assert.equal(sandbox.process, undefined);
});
test('OPTIONS gets 200', () => assert.deepEqual(route({}), { kind: 'respond', status: 200, reason: 'OK' }));
test('only the exact lab INVITE is relayed', () => {
  assert.deepEqual(route({ method: 'INVITE' }), { kind: 'relay', uri: 'sip:100@asterisk-a.invalid' });
  for (const uri of ['sip:101@sip.lab.invalid', 'sip:100@sip.lab.invalid.evil', 'sip:100@sip.lab.invalid;transport=udp', 'SIP:100@sip.lab.invalid', '']) {
    assert.deepEqual(route({ method: 'INVITE', uri }), { kind: 'respond', status: 405, reason: 'Method Not Allowed' });
  }
});
test('ACK and CANCEL are dropped without a reply', () => {
  for (const method of ['ACK', 'CANCEL']) assert.deepEqual(route({ method }), { kind: 'drop' });
});
test('other and case-mismatched methods are denied', () => {
  for (const method of ['REGISTER', 'BYE', 'invite', '', 'INVITE\r\nX: y']) {
    assert.deepEqual(route({ method }), { kind: 'respond', status: 405, reason: 'Method Not Allowed' });
  }
});
test('SDK helpers return the expected plain decisions', () => {
  const path = '/tmp/ksip-sdk-test.cjs';
  execFileSync(esbuild, ['/src/src/index.ts', '--bundle', '--format=cjs', '--platform=node', `--outfile=${path}`]);
  const sdk = require(path);
  assert.deepEqual(sdk.respond(403, 'Forbidden'), { kind: 'respond', status: 403, reason: 'Forbidden' });
  assert.deepEqual(sdk.relay('sip:100@asterisk-a.invalid'), { kind: 'relay', uri: 'sip:100@asterisk-a.invalid' });
  assert.deepEqual(sdk.drop(), { kind: 'drop' });
  assert.deepEqual(sdk.continueNative(), { kind: 'continue-native' });
  for (const status of [99, 200.5, 700, NaN]) assert.throws(() => sdk.respond(status, 'OK'));
  for (const reason of ['', 'x'.repeat(129), 'OK\r\nInjected', 'café']) assert.throws(() => sdk.respond(200, reason));
});
