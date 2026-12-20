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
		'result_error', 'fresh_preview', 'verify_categories', 'cached_dat', 'overlay_free', 'dat_limit', 'fetch_assets', 'discard_downloads', 'activate_candidate', 'apply_candidate', 'apply_configuration'
	]).replaceAll("'/etc/zarap'", 'ASSETS_DIR').replaceAll("'/etc/config/", "ASSETS_DIR + '/");
	writeFileSync(join(dir, 'saved.dat'), 'saved');
	writeFileSync(join(dir, 'one.dat'), 'stale from a failed apply');
	const script = `
import { access, chmod, mkdir, rename, stat, unlink, writefile, readfile } from 'fs';
const PREVIEW_DIR = ${JSON.stringify(dir)} + '/preview', ASSETS_DIR = ${JSON.stringify(dir)};
const CONFIG_TMP = ASSETS_DIR + '/config.tmp', NFT_TMP = ASSETS_DIR + '/nft.tmp', NFT_CHECK = ASSETS_DIR + '/check.tmp';
const CONFIG = ASSETS_DIR + '/config.json', NFT_CONFIG = ASSETS_DIR + '/rules.nft', LISTENER_WAIT = 0;
function capture() { return { output:'' }; }
function dat_index(path) { return { ok:readfile(path) == 'saved' }; }
let attempts = [], files = ['saved.dat', 'one.dat', 'two.dat'];
function validate_request(args) { return { ok:true, ruleset_detour:'direct' }; }
function resource_conflict() { return { ok:true }; }
function saved_rulesets() { return [{url:'saved.dat'}, {url:'two.dat'}]; }
function ruleset_plan() {
	return { assets:map(files, function(name) { return { file:name, url:name }; }) };
}
function startup_hint() { return 'Check .dat files'; }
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
function activate_uci_candidate() { return stage != 4; }
function sync_live_sets() { return { ok:true }; }
function live_clients_match() { return true; }
function rollback() { rollbacks++; return true; }
function restart_xray_checked() {
	if (stage == 6 || stage == 7)
		return { ok:false, listener:stage == 7, client_dns:false };
	return { ok:stage != 5 };
}
function cleanup_stale_assets() {}
function clear_assets_backup() {}
${source}
let states = [], failures = [];
for (stage = 1; stage <= 8; stage++) {
	let result = apply_configuration({ enabled:true });
	if (stage == 6 || stage == 7)
		push(failures, result);
	push(states, [result.ok ? 'success' : result.kind, !!access(ASSETS_DIR + '/one.dat'), !!access(ASSETS_DIR + '/two.dat')]);
}
printf('%J', [states, attempts, rollbacks, failures]);`;
	const [states, attempts, rollbacks, [startup, dns]] = runUcodeJson(ucode, script);
	assert.match(startup.details, /^Check \.dat files\n/);
	assert.deepEqual(JSON.parse(startup.details.split('\n')[1]), { ok: false, listener: false, client_dns: false });
	assert.match(dns.error, /защиту DNS/);
	assert.deepEqual(states, [
		['startup_error', false, false],
		['invalid', false, false],
		['prepare_failed', false, false],
		['startup_error', false, false],
		['startup_error', false, false],
		['startup_error', false, false],
		['startup_error', false, false],
		['success', true, true]
	]);
	assert.equal(rollbacks, 4);
	assert.deepEqual(attempts, Array(8).fill(['one.dat', 'two.dat']).flat());
	assert.equal(readFileSync(join(dir, 'saved.dat'), 'utf8'), 'saved');
	assert.equal(existsSync(join(dir, '.two.dat.tmp')), false);
});

test('refresh rejects unsupported bootstrap DNS before starting a domain proxy and restores the cache', { skip: !hasFs }, t => {
	const dir = mkdtempSync(join(tmpdir(), 'zarap-refresh-'));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	writeFileSync(join(dir, 'saved.dat'), 'saved');
	const backend = readBackend();
	const source = liftMany(backend, [
		'result_error', 'input_error', 'valid_ipv4', 'is_domain', 'parse_resolver', 'parse_bootstrap',
		'clear_assets_backup', 'backup_assets', 'restore_assets', 'fresh_preview', 'verify_categories', 'cached_dat', 'overlay_free', 'dat_limit', 'fetch_assets', 'refresh_rulesets'
	]).replaceAll("'/etc/zarap'", 'ASSETS_DIR');
	const results = runUcodeJson(ucode, `
import { access, chmod, mkdir, rename, stat, unlink, lsdir } from 'fs';
const PREVIEW_DIR = ${JSON.stringify(dir)} + '/preview', ASSETS_DIR = ${JSON.stringify(dir)}, ASSETS_BACKUP_DIR = ASSETS_DIR + '/backup';
${liftConstants(backend, ['const BOOTSTRAP_DEFAULT', 'const BOOTSTRAP_SCHEMES'])}
function saved_rulesets() { return [{tag:'rs_1'}]; }
function saved_rules() { return []; }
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
		'verify_categories', 'fresh_preview', 'cached_dat', 'overlay_free', 'dat_limit', 'fetch_assets', 'inspect_ruleset',
		'discard_downloads', 'cleanup_stale_assets',
		'clear_assets_backup', 'backup_assets', 'restore_assets', 'refresh_rulesets'
	]).replaceAll("'/etc/zarap'", 'ROOT');
	const result = runUcodeJson(ucode, `
import { access, chmod, open, mkdir, rename, stat, unlink, lsdir, readfile, writefile } from 'fs';
const ROOT = ${JSON.stringify(dir)};
const PREVIEW_DIR = ROOT + '/preview', ASSETS_DIR = ROOT + '/assets', ASSETS_BACKUP_DIR = ROOT + '/backup';
let source = { tag:'rs_1', url:'https://example.test/geo.dat', kind:'geosite' };
let downloads = 0, saved = [], free = 16384, limits = [];
function startup_hint() { return ''; }
function capture(cmd) {
	if (cmd != '/bin/df -k /overlay') die('unexpected command');
	return { output:'/dev/ubi0_2 45056 20480 ' + free + ' 45% /overlay' };
}
function saved_rulesets() { return saved; }
function saved_rules() { return [{ rule_sets:['rs_1:missing'] }]; }
function cursor() { return { load:function() {}, get:function() { return '0'; } }; }
function saved_outbounds() { return []; }
function saved_ruleset_detour() { return 'direct'; }
function saved_bootstrap() { return 'local'; }
function system(cmd) {
	if (cmd[0] == '/bin/cp') {
		writefile(cmd[2], readfile(cmd[1]));
		chmod(cmd[2], 0600);
		return 0;
	}
	if (cmd[0] != '/usr/bin/curl') die('unexpected command');
	downloads++;
	let limit = index(cmd,'--max-filesize');
	if (limit < 0) die('missing size limit');
	push(limits, int(cmd[limit+1]));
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
let tmp = PREVIEW_DIR + '/' + created[0];
let mode = stat(ASSETS_DIR + '/' + created[0]).mode & 0777;
discard_downloads(created);
let after = [downloads, !!access(tmp), !!access(ASSETS_DIR + '/' + created[0]), mode];
let retry = fetch_assets(plan.assets, [], 'direct', 'local', false, []);
cleanup_stale_assets(plan.assets);
let retried = [retry.ok, downloads, !!access(tmp)];
saved = [source];
let file = ASSETS_DIR + '/' + created[0];
writefile(file, 'previous');
let failed = refresh_rulesets();
let old = readfile(file);
let recovery = [];
for (let data in ['corrupt', '']) {
	writefile(file, data);
	let preview = inspect_ruleset(source);
	let unchanged = readfile(file) == data;
	let copy = fetch_assets(plan.assets, [], 'direct', 'local', false, []);
	push(recovery, [preview.ok, unchanged, copy.ok, verify_categories(plan).ok, downloads]);
	cleanup_stale_assets(plan.assets);
}
let cached = inspect_ruleset(source);
free = 512;
let full = refresh_rulesets();
printf('%J', {info, again, before, applied, checked, after, retried, failed, downloads, old,
	recovery, cached, limits, full, retained:verify_categories(plan).ok,
	geoip:dat_index(ROOT + '/ips','geoip'), wrong:dat_index(ROOT + '/ips','geosite'),
	truncated:dat_index(ROOT + '/cut','geosite'), malformed:dat_index(ROOT + '/bad','geosite')});`);
	assert.deepEqual(result.info, { ok: true, categories: ['openai', 'youtube'], size: domains.length });
	assert.deepEqual(result.again, result.info);
	assert.deepEqual(result.before, [1, false]);
	assert.equal(result.applied.ok, true);
	assert.equal(result.checked.ok, true);
	assert.deepEqual(result.after, [1, true, false, 0o644]);
	assert.deepEqual(result.retried, [true, 1, false]);
	assert.match(result.failed.error, /rs_1:missing/);
	assert.deepEqual(result.recovery, [[true, true, true, true, 3], [true, true, true, true, 4]]);
	assert.deepEqual(result.cached, result.info);
	assert.equal(result.downloads, 4);
	assert.deepEqual(result.limits, [32, 15, 32, 32].map(n => n * 1024 * 1024));
	assert.match(result.full.error, /Недостаточно места/);
	assert.equal(result.retained, true);
	assert.equal(result.old, 'previous');
	assert.deepEqual(result.geoip.categories, ['telegram']);
	for (const key of ['wrong', 'truncated', 'malformed'])
		assert.equal(result[key].ok, false);
});

test('DAT readers ignore unsupported names and only GeoSite accepts attribute fallback', { skip: !hasFs }, t => {
	const dir = mkdtempSync(join(tmpdir(), 'zarap-names-'));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	const label = name => Buffer.concat([Buffer.from([10, name.length + 2, 10, name.length]), Buffer.from(name)]);
	const unknown = Buffer.concat([label('a+b'), label('X'.repeat(65))]);
	writeFileSync(join(dir, 'site'), Buffer.concat([unknown, domains]));
	writeFileSync(join(dir, 'ip'), ips);
	writeFileSync(join(dir, 'unknown'), unknown);
	const source = liftMany(readBackend(), [
		'result_error', 'input_error', 'dat_varint', 'read_dat_index', 'dat_index', 'verify_categories'
	]);
	const results = runUcodeJson(ucode, `
import { open, stat } from 'fs';
const ASSETS_DIR = ${JSON.stringify(dir)};
${source}
function verify(kind, file, category) {
	return verify_categories({ by_tag:{ ref:{ kind, file, category } } }).ok;
}
printf('%J', [dat_index(ASSETS_DIR + '/site', 'geosite').categories,
	dat_index(ASSETS_DIR + '/unknown', 'geosite').ok, verify('geosite','site','openai@cn'),
	verify('geoip','ip','telegram@cn'), verify('geoip','ip','telegram')]);`);
	assert.deepEqual(results, [['openai', 'youtube'], false, true, false, true]);
});

test('a later successful operation clears only older Xray rollback warnings', { skip: !ucode }, () => {
	const warning = 'daemon.err xray: Failed to reload GeoData after downloading assets, rolling back';
	const ok = 'user.notice zarap: xray geodata verified';
	const logs = [warning, [warning, ok].join('\n'), [warning, ok, warning].join('\n')];
	const source = liftMany(readBackend(), ['geodata_rollback']);
	const result = runUcodeJson(ucode, `${source}
printf('%J', map(${JSON.stringify(logs)}, function(log) { return geodata_rollback(log); }));`);
	assert.deepEqual(result, [true, false, true]);
});

test('temporary fetch Xray must own the socket, credentials stay private and are removed', { skip: !hasFs }, t => {
	const dir = mkdtempSync(join(tmpdir(), 'zarap-helper-'));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	const source = liftMany(readBackend(), ['result_error', 'fetch_assets']);
	const results = runUcodeJson(ucode, `
import { mkdir, unlink, writefile, open, chmod, stat, rename, access } from 'fs';
const PREVIEW_DIR = ${JSON.stringify(dir)};
${liftConstants(readBackend(), ['const FETCH_CONFIG_TMP', 'const FETCH_SOCKS_PORT'])}
let mode, started, downloaded, killed, permissions;
function lstat(path) { let info = stat(path); info.uid = 0; return info; }
function is_domain() { return false; }
function outbound_json() { return { secret: 'private' }; }
function dat_limit() { return 100; }
function capture(cmd) {
	if (index(cmd, '/usr/bin/xray') == 0) {
		started = true;
		permissions = stat(FETCH_CONFIG_TMP).mode & 0777;
		return { code:0, output:'12' };
	}
	if (!started && mode != 'busy') return { code:0, output:'' };
	return { code:0, output:'users:(("xray",pid=' + (mode == 'ok' ? '12' : '123') + ',fd=7))' };
}
function system(cmd) {
	if (cmd[0] == '/bin/kill') killed = cmd[1];
	if (cmd[0] == '/usr/bin/curl') {
		if (access(FETCH_CONFIG_TMP)) die('credentials left on disk');
		if (cmd[index(cmd, '--proto-redir')+1] != '=https' || cmd[index(cmd, '--max-redirs')+1] != '5') die('redirects');
		downloaded = true;
		writefile(cmd[length(cmd)-2], 'ok');
	}
	return 0;
}
${source}
let runs = [];
for (let which in ['busy', 'other', 'ok']) {
	mode = which; started = false; downloaded = false; killed = ''; permissions = 0;
	let result = fetch_assets([{file:'a.dat',url:'https://example.test/a'}], [{tag:'out_1'}], 'out_1', 'local', true, null, true);
	push(runs, [result.ok, started, downloaded, killed, permissions, !!access(FETCH_CONFIG_TMP)]);
}
printf('%J', runs);`);
	assert.deepEqual(results, [
		[false, false, false, '', 0, false],
		[false, true, false, '12', 0o600, false],
		[true, true, true, '12', 0o600, false]
	]);
});

test('short Reality IDs are masked in context without damaging addresses and timestamps', { skip: !ucode }, () => {
	const text = '2026-01-01 01:01:01 10.1.0.101 table sid=01 shortId: ab short_id=01 "short_id":"01"';
	const result = runUcodeJson(ucode, `
function saved_outbounds() { return [{short_id:'01'}, {short_id:'ab'}]; }
function capture() { return {output:${JSON.stringify(text)}}; }
${liftMany(readBackend(), ['logs'])}
printf('%J', logs());`);
	assert.equal(result.logs, '2026-01-01 01:01:01 10.1.0.101 table sid=[скрыто] shortId=[скрыто] short_id=[скрыто] "секрет":"[скрыто]"');
});
