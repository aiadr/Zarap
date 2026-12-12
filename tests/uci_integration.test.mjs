import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import { execQuiet, findUcode, liftConstants, liftMany, readBackend, runUcodeJson } from './ucode_helper.mjs';

const ucode = findUcode();
const hasUci = ucode && execQuiet(ucode, ['-e', 'import { cursor } from "uci"; cursor();']).status === 0;
if (process.env.REQUIRE_UCI)
	assert.ok(hasUci, 'CI requires the real ucode UCI module');

describe('UCI on disk', { skip: !hasUci && 'no ucode UCI module' }, () => {
	const source = readBackend();
	const backend = liftConstants(source, [
		'const CONFIG ', 'const ASSETS_DIR ', 'const DNS_', 'const BOOTSTRAP_DEFAULT',
		'const TUNNEL_DEFAULT', 'const RULESET_INTERVAL_DEFAULT', 'const BOOTSTRAP_SCHEMES'
	]) + '\n' + liftMany(source, [
		'normalize_mac', 'valid_ipv4', 'normalize_domain', 'normalize_cidr', 'normalize_port',
		'valid_ruleset_tag', 'dns_routes', 'dns_domain_tags', 'dnsmasq_section',
		'dnsmasq_take_over', 'dnsmasq_hand_back', 'dns_forward_entries', 'uci_dns_rules',
		'configure_dnsmasq', 'configure_uci', 'uci_list', 'saved_rules', 'saved_rulesets',
		'guarded_macs', 'saved_policy', 'saved_bootstrap', 'saved_tunnel_dns',
		'result_error', 'input_error', 'parse_resolver', 'parse_bootstrap', 'parse_tunnel_dns',
		'validate_outbounds', 'validate_rulesets', 'validate_ruleset_detour', 'validate_ruleset_interval',
		'validate_rules', 'valid_target', 'validate_clients', 'validate_request'
	]);

	function run(t, zarap, dhcp, script) {
		const dir = mkdtempSync(join(tmpdir(), 'zarap-uci-'));
		t.after(() => rmSync(dir, { recursive: true, force: true }));
		mkdirSync(join(dir, 'delta'));
		for (const [name, content] of Object.entries({ zarap, dhcp, xray: '' }))
			writeFileSync(join(dir, name), content + '\n');
		return runUcodeJson(ucode, `
import { cursor as new_cursor } from 'uci';
function cursor() { return new_cursor(${JSON.stringify(dir)}, ${JSON.stringify(join(dir, 'delta'))}); }
function resolve_static_leases(clients) { return { ok:true, clients:clients }; }
${backend}
function apply(enabled, resolve_all, rules, sets) {
	let u = cursor();
	configure_uci(u, [], rules, 'direct', enabled, [], sets, 'direct', '1d',
		'udp://192.0.2.1', resolve_all, 'tcp://192.0.2.2');
	for (let name in ['zarap', 'dhcp', 'xray'])
		if (!u.commit(name)) die('commit failed: ' + name);
	let c = cursor();
	return { dns: c.get_all('dhcp', 'dns'), main: c.get_all('zarap', 'main') };
}
${script}`);
	}

	test('legacy DNS can be retained during disable but is never used to start Xray', t => {
		const result = run(t, `config zarap main
	option bootstrap_dns 'tls://192.0.2.1#resolver.test'
	option tunnel_dns 'https://192.0.2.2#resolver.test'`, 'config dnsmasq dns', `
let args = { bootstrap_dns:saved_bootstrap(), tunnel_dns:saved_tunnel_dns(), resolve_all:true };
let off = validate_request(args, false);
let on = validate_request(args, true);
args.bootstrap_dns = 'tls://192.0.2.3';
printf('%J', [off, on, validate_request(args, false)]);`);
		assert.equal(result[0].ok, true);
		assert.equal(result[0].bootstrap_dns, 'tls://192.0.2.1#resolver.test');
		assert.equal(result[0].legacy_dns, true);
		assert.match(result[1].error, /DoT/);
		assert.equal(result[2].ok, false);
	});

	test('two applies and disable restore previously absent keys across fresh cursors', t => {
		const result = run(t, "config zarap 'main'", "config dnsmasq 'dns'", `
let rules = [{ target:'out_1', domains:['one.test'] }, { target:'out_2', domains:['two.test'] }];
let first = apply(true, true, rules, []);
let again = apply(true, true, rules, []);
let off = apply(false, true, rules, []);
printf('%J', [first, again, off]);`);
		const [first, again, off] = result;
		assert.deepEqual(first.dns.server, ['127.0.0.1#5353', '/one.test/127.0.0.1#5353', '/two.test/127.0.0.1#5354']);
		assert.deepEqual(again.dns, first.dns);
		assert.equal(again.main.dns_taken, '1');
		assert.equal(off.main.dns_taken, undefined);
		for (const key of ['server', 'noresolv', 'cachesize'])
			assert.equal(off.dns[key], undefined);
	});

	test('recovers a pre-marker takeover without saving the local listener as upstream', t => {
		const result = run(t, `config zarap main
	option enabled 1
	option resolve_all 1
	option saved_dns_cachesize 500`, `config dnsmasq dns
	list server '127.0.0.1#5353'
	option noresolv 1
	option cachesize 0`, `
apply(true, true, [], []);
printf('%J', apply(false, false, [], []));`);
		assert.equal(result.dns.cachesize, '500');
		assert.equal(result.dns.server, undefined);
		assert.equal(result.dns.noresolv, undefined);
	});

	test('restores foreign upstreams and scalar options after going back to scoped DNS', t => {
		const result = run(t, 'config zarap main', `config dnsmasq dns
	list server '8.8.8.8'
	list server '/corp.test/127.0.0.1#5354'
	option noresolv 0
	option cachesize 500`, `
apply(true, true, [], []);
printf('%J', apply(true, false, [{ target:'out_1', domains:['one.test'] }], []));`);
		assert.deepEqual(result.dns.server, ['8.8.8.8', '/corp.test/127.0.0.1#5354', '/one.test/127.0.0.1#5353']);
		assert.equal(result.dns.noresolv, '0');
		assert.equal(result.dns.cachesize, '500');
	});

	test('drops legacy lists and whole dependent rules only at apply, retaining DAT and unrelated rules', t => {
		const result = run(t, `config zarap main
config ruleset rs_1
	option url 'https://example.test/one.SRS?rev=1'
config ruleset rs_2
	option url 'https://example.test/two.dat'
	option kind geosite
	option category youtube
config ruleset rs_3
	option url 'https://example.test/download'
	option update_interval 1d
config rule
	list client '00:11:22:33:44:55'
	list rule_set rs_1
	list rule_set rs_2
	list domain one.test
	option target out_1
config rule
	list rule_set rs_2
	option target block
config rule
	list rule_set rs_3
	option target direct
config rule
	list domain keep.test
	option target direct`, `config dnsmasq dns
	list server '/one.test/127.0.0.1#5353'
	list server '8.8.8.8'`, `
let policy = saved_policy();
let original = saved_rules();
let off = apply(false, false, policy.rules, policy.rulesets);
printf('%J', [policy, original, off, saved_policy()]);`);
		const [policy, original, off, saved] = result;
		assert.equal(original.length, 4);
		assert.deepEqual(policy.legacy, { lists: ['rs_1', 'rs_3'], rules: 2, released: ['00:11:22:33:44:55'] });
		assert.deepEqual(saved.rules, [original[1], original[3]]);
		assert.deepEqual(saved.rulesets.map(r => r.tag), ['rs_2']);
		assert.deepEqual(saved.legacy.lists, []);
		assert.deepEqual(off.dns.server, ['8.8.8.8']);
	});
});
