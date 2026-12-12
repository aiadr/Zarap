import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { findUcode, liftMany, readBackend, runUcodeJson, execQuiet } from './ucode_helper.mjs';

const ucode = findUcode();
const hasFs = ucode && execQuiet(ucode, ['-e', 'import { stat } from "fs";']).status === 0;
if (process.env.REQUIRE_UCI) assert.ok(hasFs);

test('apply retries bad or partial downloads and keeps existing files', { skip: !hasFs }, t => {
	const dir = mkdtempSync(join(tmpdir(), 'zarap-assets-'));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	const source = liftMany(readBackend(), [
		'result_error', 'fetch_assets', 'discard_downloads', 'apply_configuration'
	]).replaceAll("'/etc/zarap'", 'ASSETS_DIR');
	writeFileSync(join(dir, 'saved.dat'), 'saved');
	writeFileSync(join(dir, 'one.dat'), 'stale from a failed apply');
	const script = `
import { access, chmod, mkdir, rename, stat, unlink, writefile, readfile } from 'fs';
const ASSETS_DIR = ${JSON.stringify(dir)};
const CONFIG_TMP = ASSETS_DIR + '/config.tmp', NFT_TMP = ASSETS_DIR + '/nft.tmp', NFT_CHECK = ASSETS_DIR + '/check.tmp';
let attempts = [], files = ['saved.dat', 'one.dat', 'two.dat'];
function validate_request(args) { return { ok:true, ruleset_detour:'direct' }; }
function resource_conflict() { return { ok:true }; }
function saved_rulesets() { return [{url:'saved.dat'}]; }
function ruleset_plan() {
	return { assets:map(files, function(name) { return { file:name, url:name }; }) };
}
function startup_hint() { return ''; }
let stage;
function system(cmd) {
	if (cmd[0] != '/usr/bin/curl') die('unexpected command');
	let file = cmd[length(cmd) - 1];
	push(attempts, file);
	if (stage == 1 && file == 'two.dat') return 1;
	writefile(cmd[length(cmd) - 2], stage == 2 ? '<html>' : 'valid');
	return 0;
}
function validate_candidate() {
	return { ok:readfile(ASSETS_DIR + '/one.dat') == 'valid', kind:'invalid' };
}
// Stop after file validation. The test must never activate a UCI candidate.
function prepare_uci_candidate() { return { ok:false, kind:'validated' }; }
${source}
let states = [];
for (stage = 1; stage <= 3; stage++) {
	let result = apply_configuration({ enabled:true });
	push(states, [result.kind, !!access(ASSETS_DIR + '/one.dat'), !!access(ASSETS_DIR + '/two.dat')]);
}
printf('%J', [states, attempts]);`;
	const [states, attempts] = runUcodeJson(ucode, script);
	assert.deepEqual(states, [
		['startup_error', false, false],
		['invalid', false, false],
		['validated', true, true]
	]);
	assert.deepEqual(attempts, Array(3).fill(['one.dat', 'two.dat']).flat());
	assert.equal(readFileSync(join(dir, 'saved.dat'), 'utf8'), 'saved');
	assert.equal(existsSync(join(dir, '.two.dat.tmp')), false);
});
