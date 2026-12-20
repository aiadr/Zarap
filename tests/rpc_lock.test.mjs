import assert from 'node:assert/strict';
import { test } from 'node:test';
import { findUcode, liftMany, readBackend, runUcodeJson } from './ucode_helper.mjs';

const ucode = findUcode();
test('RPC operations sharing files and services refuse a busy lock and release on error', { skip: !ucode }, () => {
	const source = readBackend();
	const methods = source.slice(source.indexOf('const methods = {'), source.indexOf("return { 'zarap': methods };"));
	const result = runUcodeJson(ucode, `
let busy = true;
function acquire_lock() { if (busy) return null; busy = true; return true; }
function release_lock(fd) { busy = false; }
${liftMany(source, ['result_error', 'locked'])}
${methods}
let refused = [];
for (let key in ['apply', 'validate', 'stop', 'restart', 'refresh_rulesets', 'inspect_ruleset', 'update_component', 'updates']) {
	let response = methods[key].call({ args: { refresh: true } });
	if (index(response.error, 'Другая операция') == 0) push(refused, key);
}
busy = false;
let early = locked(function() { return busy; })();
let raised = false;
try { locked(function() { die('test'); })(); } catch (e) { raised = true; }
printf('%J', [length(refused), early, raised, busy]);`);
	assert.deepEqual(result, [8, true, true, false]);
});
