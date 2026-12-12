import { domains, ips } from './fixtures/dat.mjs';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { findUcode, liftConstants, liftMany, readBackend, runUcodeJson, execQuiet } from './ucode_helper.mjs';

const ucode = findUcode();
const hasFs = ucode && execQuiet(ucode, ['-e', 'import { stat } from "fs";']).status === 0;
if (process.env.REQUIRE_UCI) assert.ok(hasFs);

test('apply retries bad or partial downloads and keeps existing files', { skip: !hasFs }, t => {
	const dir = mkdtempSync(join(tmpdir(), 'zarap-assets-'));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	const source = liftMany(readBackend(), [
		'result_error', 'fresh_preview', 'verify_categories', 'fetch_assets', 'discard_downloads', 'apply_candidate', 'apply_configuration'
	]).replaceAll("'/etc/zarap'", 'ASSETS_DIR').replaceAll("'/etc/config/", "ASSETS_DIR + '/");
	writeFileSync(join(dir, 'saved.dat'), 'saved');
	writeFileSync(join(dir, 'one.dat'), 'stale from a failed apply');
	const script = `
import { access, chmod, mkdir, rename, stat, unlink, writefile, readfile } from 'fs';
const PREVIEW_DIR = ${JSON.stringify(dir)} + '/preview', ASSETS_DIR = ${JSON.stringify(dir)};
const CONFIG_TMP = ASSETS_DIR + '/config.tmp', NFT_TMP = ASSETS_DIR + '/nft.tmp', NFT_CHECK = ASSETS_DIR + '/check.tmp';
const CONFIG = ASSETS_DIR + '/config.json', NFT_CONFIG = ASSETS_DIR + '/rules.nft', LISTENER_WAIT = 0;
let attempts = [], files = ['saved.dat', 'one.dat', 'two.dat'];
function validate_request(args) { return { ok:true, ruleset_detour:'direct' }; }
function resource_conflict() { return { ok:true }; }
function saved_rulesets() { return [{url:'saved.dat'}, {url:'two.dat'}]; }
function ruleset_plan() {
	return { assets:map(files, function(name) { return { file:name, url:name }; }) };
}
function startup_hint() { return ''; }
let stage;
function system(cmd) {
	if (index(cmd[0], '/etc/init.d/') == 0)
		return stage == 5 && cmd[0] == '/etc/init.d/xray' ? 1 : 0;
	if (cmd[0] != '/usr/bin/curl') die('unexpected command');
	let file = cmd[length(cmd) - 1];
	push(attempts, file);
	if (stage == 1 && file == 'two.dat') return 1;
	writefile(cmd[length(cmd) - 2], stage == 2 ? '<html>' : 'valid');
	return 0;
}
function validate_candidate() {
	if (stage >= 4) {
		writefile(CONFIG_TMP, '{}');
		writefile(NFT_TMP, '');
	}
	return { ok:readfile(ASSETS_DIR + '/one.dat') == 'valid', kind:'invalid' };
}
let rollbacks = 0;
function prepare_uci_candidate() { return { ok:stage != 3, kind:'prepare_failed' }; }
function legacy_zarap_sing_box() { return false; }
function activate_uci_candidate() { return stage != 4; }
function sync_live_sets() { return { ok:true }; }
function live_clients_match() { return true; }
function rollback() { rollbacks++; return true; }
function check_runtime() { return { ok:stage != 6 }; }
function cleanup_stale_assets() {}
function clear_assets_backup() {}
${source}
let states = [];
for (stage = 1; stage <= 7; stage++) {
	let result = apply_configuration({ enabled:true });
	push(states, [result.ok ? 'success' : result.kind, !!access(ASSETS_DIR + '/one.dat'), !!access(ASSETS_DIR + '/two.dat')]);
}
printf('%J', [states, attempts, rollbacks]);`;
	const [states, attempts, rollbacks] = runUcodeJson(ucode, script);
	assert.deepEqual(states, [
		['startup_error', false, false],
		['invalid', false, false],
		['prepare_failed', false, false],
		['startup_error', false, false],
		['startup_error', false, false],
		['startup_error', false, false],
		['success', true, true]
	]);
	assert.equal(rollbacks, 3);
	assert.deepEqual(attempts, Array(7).fill(['one.dat', 'two.dat']).flat());
	assert.equal(readFileSync(join(dir, 'saved.dat'), 'utf8'), 'saved');
	assert.equal(existsSync(join(dir, '.two.dat.tmp')), false);
});

test('refresh rejects legacy bootstrap DNS before starting a domain proxy and restores the cache', { skip: !hasFs }, t => {
	const dir = mkdtempSync(join(tmpdir(), 'zarap-refresh-'));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	writeFileSync(join(dir, 'saved.dat'), 'saved');
	const backend = readBackend();
	const source = liftMany(backend, [
		'result_error', 'input_error', 'valid_ipv4', 'is_domain', 'parse_resolver', 'parse_bootstrap',
		'clear_assets_backup', 'backup_assets', 'restore_assets', 'fresh_preview', 'verify_categories', 'fetch_assets', 'refresh_rulesets'
	]).replaceAll("'/etc/zarap'", 'ASSETS_DIR');
	const results = runUcodeJson(ucode, `
import { access, chmod, mkdir, rename, stat, unlink, lsdir } from 'fs';
const PREVIEW_DIR = ${JSON.stringify(dir)} + '/preview', ASSETS_DIR = ${JSON.stringify(dir)}, ASSETS_BACKUP_DIR = ASSETS_DIR + '/backup';
${liftConstants(backend, ['const BOOTSTRAP_DEFAULT', 'const BOOTSTRAP_SCHEMES'])}
function saved_policy() { return { legacy:{ lists:[] }, rulesets:[{tag:'rs_1'}] }; }
function ruleset_plan() { return { assets:[{file:'saved.dat', url:'https://example.test/saved.dat'}] }; }
function cursor() { return { load:function() {}, get:function() { return '0'; } }; }
function saved_outbounds() { return [{tag:'out_1', server:'example.test'}]; }
function saved_ruleset_detour() { return 'out_1'; }
let resolver;
function saved_bootstrap() { return resolver; }
function capture() { die('unexpected helper launch'); }
${source}
let errors = [];
for (let value in ['tls://192.0.2.1', 'https://192.0.2.1#resolver.test']) {
	resolver = value;
	push(errors, refresh_rulesets());
}
printf('%J', errors);`);
	for (const result of results) assert.equal(result.kind, 'input_error');
	assert.match(results[0].error, /DoT/);
	assert.match(results[1].error, /#имя/);
	assert.equal(readFileSync(join(dir, 'saved.dat'), 'utf8'), 'saved');
});

test('indexes DAT headers, reuses preview on apply and rolls back a missing category', { skip: !hasFs }, t => {
	const dir = mkdtempSync(join(tmpdir(), 'zarap-preview-'));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	writeFileSync(join(dir, 'domains'), domains);
	writeFileSync(join(dir, 'ips'), ips);
	writeFileSync(join(dir, 'cut'), domains.subarray(0, -1));
	writeFileSync(join(dir, 'bad'), Buffer.from([10, 128, 128, 128, 128, 128, 128]));
	const source = liftMany(readBackend(), [
		'result_error', 'input_error', 'valid_ruleset_tag', 'validate_rulesets', 'validate_ruleset_detour',
		'validate_outbounds', 'asset_filename', 'ruleset_plan', 'dat_varint', 'read_dat_index', 'dat_index',
		'verify_categories', 'fresh_preview', 'fetch_assets', 'inspect_ruleset',
		'clear_assets_backup', 'backup_assets', 'restore_assets', 'refresh_rulesets'
	]).replaceAll("'/etc/zarap'", 'ROOT');
	const result = runUcodeJson(ucode, `
import { access, chmod, open, mkdir, rename, stat, unlink, lsdir, readfile, writefile } from 'fs';
const ROOT = ${JSON.stringify(dir)};
const PREVIEW_DIR = ROOT + '/preview', ASSETS_DIR = ROOT + '/assets', ASSETS_BACKUP_DIR = ROOT + '/backup';
let source = { tag:'rs_1', url:'https://example.test/geo.dat', kind:'geosite' };
let downloads = 0, saved = [];
function saved_rulesets() { return saved; }
function saved_policy() {
	return { legacy:{ lists:[] }, rulesets:saved, rules:[{ rule_sets:['rs_1:missing'] }] };
}
function cursor() { return { load:function() {}, get:function() { return '0'; } }; }
function saved_outbounds() { return []; }
function saved_ruleset_detour() { return 'direct'; }
function saved_bootstrap() { return 'local'; }
function system(cmd) {
	if (cmd[0] == '/bin/cp') {
		writefile(cmd[2], readfile(cmd[1]));
		return 0;
	}
	if (cmd[0] != '/usr/bin/curl') die('unexpected command');
	downloads++;
	writefile(cmd[length(cmd)-2], readfile(ROOT + '/domains'));
	return 0;
}
${source}
let info = inspect_ruleset(source);
let again = inspect_ruleset(source);
let before = [downloads, !!access(ASSETS_DIR)];
let plan = ruleset_plan([{rule_sets:['rs_1:youtube','rs_1:openai']}], [source]);
let created = [];
let applied = fetch_assets(plan.assets, [], 'direct', 'local', false, created);
let checked = verify_categories(plan);
let after = [downloads, !!access(PREVIEW_DIR + '/' + created[0])];
saved = [source];
let file = ASSETS_DIR + '/' + created[0];
writefile(file, 'previous');
let failed = refresh_rulesets();
printf('%J', {info, again, before, applied, checked, after, failed, downloads, old:readfile(file),
	geoip:dat_index(ROOT + '/ips','geoip'), wrong:dat_index(ROOT + '/ips','geosite'),
	truncated:dat_index(ROOT + '/cut','geosite'), malformed:dat_index(ROOT + '/bad','geosite')});`);
	assert.deepEqual(result.info, { ok: true, categories: ['openai', 'youtube'], size: domains.length });
	assert.deepEqual(result.again, result.info);
	assert.deepEqual(result.before, [1, false]);
	assert.equal(result.applied.ok, true);
	assert.equal(result.checked.ok, true);
	assert.deepEqual(result.after, [1, false]);
	assert.match(result.failed.error, /rs_1:missing/);
	assert.equal(result.downloads, 2);
	assert.equal(result.old, 'previous');
	assert.deepEqual(result.geoip.categories, ['telegram']);
	for (const key of ['wrong', 'truncated', 'malformed'])
		assert.equal(result[key].ok, false);
});
