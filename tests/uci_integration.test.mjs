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
		'const CAPTURE_PORT', 'const MARK ',
		'const CONFIG ', 'const INBOUND_TAG ', 'const ASSETS_DIR ', 'const DNS_', 'const BOOTSTRAP_DEFAULT',
		'const TUNNEL_DEFAULT', 'const RULESET_INTERVAL_DEFAULT', 'const BOOTSTRAP_SCHEMES'
	]) + '\n' + liftMany(source, [
		'normalize_mac', 'valid_ipv4', 'normalize_domain', 'normalize_cidr', 'normalize_port',
		'valid_ruleset_tag', 'dns_routes', 'dns_domain_tags', 'dnsmasq_section',
		'dnsmasq_take_over', 'dnsmasq_hand_back', 'dns_forward_entries', 'uci_dns_rules',
		'configure_dnsmasq', 'configure_uci', 'uci_list', 'saved_rules', 'saved_rulesets',
		'guarded_macs', 'saved_policy', 'saved_bootstrap', 'saved_tunnel_dns', 'static_leases',
		'conditional_rule', 'device_routing', 'xray_domains', 'rule_jsons', 'nft_set', 'nft_config',
		'result_error', 'input_error', 'parse_resolver', 'parse_bootstrap', 'parse_tunnel_dns',
		'validate_outbounds', 'validate_rulesets', 'validate_ruleset_detour', 'validate_ruleset_interval',
		'is_private_mac', 'ipv4_number', 'ipv4_text', 'address_suggester', 'device_list',
		'valid_client_name', 'resolve_static_leases', 'validate_rules', 'valid_target', 'validate_clients', 'validate_request'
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
let dynamic = {};
function current_dhcp_leases() { return dynamic; }
function lan_ipv4() { return { address:'192.168.8.1', mask:24 }; }
function ipv4_in_lan(ip) { return index(ip, '192.168.8.') == 0; }
function connect() { return null; }
function direct_networks() { return { v4:['192.168.1.0/24'], v6:['fe80::/10'] }; }
${backend}
function apply(enabled, resolve_all, rules, sets, clients) {
	let u = cursor();
	configure_uci(u, [], rules, 'direct', enabled, clients || [], sets, 'direct', '1d',
		'udp://192.0.2.1', resolve_all, 'tcp://192.0.2.2');
	for (let name in ['zarap', 'dhcp', 'xray'])
		if (!u.commit(name)) die('commit failed: ' + name);
	let c = cursor();
	return { dns: c.get_all('dhcp', 'dns'), lan: c.get_all('dhcp', 'lan'), main: c.get_all('zarap', 'main') };
}
${script}`);
	}

	test('repeated applies preserve absent IPv6 settings, explicit values and older snapshots', t => {
		for (const [main, lan, saved] of [
			['', '', {}],
			['', 'option ra server\noption dhcpv6 disabled', { saved_ra: 'server', saved_dhcpv6: 'disabled' }],
			['option saved_ndp relay', 'option ndp disabled\noption ra disabled\noption dhcpv6 disabled', { saved_ndp: 'relay' }]
		]) {
			const snapshots = run(t, 'config zarap main\n' + main, 'config dnsmasq dns\nconfig dhcp lan\n' + lan, `
let on = apply(true, false, [], []);
let off = apply(false, false, [], []);
printf('%J', [on, off]);`);
			for (const snapshot of snapshots) {
				assert.equal(snapshot.main.ipv6_taken, '1');
				for (const key of ['ra', 'dhcpv6', 'ndp']) {
					assert.equal(snapshot.lan[key], 'disabled');
					assert.equal(snapshot.main['saved_' + key], saved['saved_' + key]);
				}
			}
		}
	});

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

	test('migrates shared DAT categories without changing order, targets or client guards and is idempotent', t => {
		const [policy, saved, disk] = run(t, `config zarap main
config ruleset rs_4
	option label 'Domains'
	option kind geosite
	option url 'https://example.test/site.dat'
	option category YouTube
config ruleset rs_5
	option kind geosite
	option url 'https://example.test/site.dat'
	option category openai
config rule
	list client '10:20:30:40:50:60'
	list rule_set rs_5
	list rule_set rs_4
	option target block
config rule
	list rule_set rs_4
	option target direct`, 'config dnsmasq dns', `
let policy = saved_policy();
apply(false, false, policy.rules, policy.rulesets);
printf('%J', [policy, saved_policy(), cursor().get_all('zarap', 'rs_4')]);`);
		assert.deepEqual(policy.rulesets, [
			{ tag: 'rs_4', label: 'Domains', kind: 'geosite', url: 'https://example.test/site.dat' }
		]);
		assert.deepEqual(policy.rules.map(r => [r.target, r.rule_sets]), [
			['block', ['rs_4:openai', 'rs_4:youtube']], ['direct', ['rs_4:youtube']]
		]);
		assert.deepEqual(policy.rules[0].clients, ['10:20:30:40:50:60']);
		assert.deepEqual(saved, policy);
		assert.equal('category' in disk, false);
	});

	test('lists legacy tags in UCI order in the migration warning', t => {
		const result = run(t, `config zarap main
config ruleset rs_2
	option url 'https://example.test/two.srs'
config ruleset rs_10
	option url 'https://example.test/ten.srs'`, 'config dnsmasq dns',
			"printf('%J', saved_policy().legacy.lists);");
		assert.deepEqual(result, ['rs_2', 'rs_10']);
	});

	test('keeps remaining destinations and order, drops empty LAN rules, and leaves disk intact until apply', t => {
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
	list rule_set rs_1
	list rule_set rs_2
	list port '443'
	option network tcp
	option target out_1
config rule
	list rule_set rs_2
	option target block
config rule
	list rule_set rs_3
	list port '80'
	option network tcp
	option target block
config rule
	list rule_set rs_3
	list domain one.test
	option target out_1
config rule
	list rule_set rs_1
	list rule_set rs_3
	list ip_cidr '192.0.2.0/24'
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
		assert.equal(original.length, 6);
		assert.deepEqual(original[0].rule_sets, ['rs_1', 'rs_2']);
		assert.deepEqual(policy.legacy, { lists: ['rs_1', 'rs_3'], trimmed: [1, 3, 4], blocked: [], dropped: 1 });
		assert.deepEqual(saved.rules, [
			{ ...original[0], rule_sets: ['rs_2:youtube'] }, { ...original[1], rule_sets: ['rs_2:youtube'] },
			{ ...original[3], rule_sets: [] }, { ...original[4], rule_sets: [] }, original[5]
		]);
		assert.deepEqual(saved.rulesets.map(r => r.tag), ['rs_2']);
		assert.deepEqual(saved.legacy.lists, []);
		assert.deepEqual(off.dns.server, ['8.8.8.8']);
	});

	test('managed names allow Russian UTF-8 and enforce the byte limit regardless of a supplied ownership flag', t => {
		const names = ['АЯая Ёё ПпРр-Z9_.', 'а'.repeat(31) + 'z', 'а'.repeat(32), 'TV (room)', 'і', 'ё!', 'A<B'];
		const result = run(t, 'config zarap main', 'config dnsmasq dns', `
let accepted = map(${JSON.stringify(names)}, function(name) {
	let checked = validate_clients([{ mac:'00:11:22:33:44:55', ip:'192.168.8.2', name:name, foreign_lease:true }]);
	return checked.ok && resolve_static_leases(checked.clients).ok;
});
printf('%J', accepted);`);
		assert.deepEqual(result, [true, true, false, false, false, false, false]);
	});

	test('import previews local leases, rejects a DHCP race and guards the imported MACs after reload', t => {
		const result = run(t, 'config zarap main', `config dnsmasq dns
config host local
	option mac '00:11:22:33:44:55'
	option ip '192.168.8.2'
	option name 'TV (Room №1) +'`, `
let macs = ['00:11:22:33:44:55', '10:20:30:40:50:60', 'FC:D2:02:D3:28:63'];
dynamic[macs[1]] = { ip:'192.168.8.3', name:'old' };
let preview = device_list([], 'direct', macs);
let clients = map(preview, function(d) {
	return { mac:d.mac, name:d.foreign_lease ? 'Ignored (old)' : 'Планшет', ip:d.ip || d.suggested_ip };
});
let checked = validate_clients(clients);
if (!checked.ok) die(checked.error);
dynamic['00:00:00:00:00:11'] = { ip:'192.168.8.4' };
let stale = resolve_static_leases(checked.clients);
delete dynamic['00:00:00:00:00:11'];
let resolved = resolve_static_leases(checked.clients);
if (!resolved.ok) die(resolved.error);
if (resolved.clients[0].name != 'TV (Room №1) +') die('foreign lease name was replaced');
apply(false, false, [{ clients:macs, target:'block' }], [], resolved.clients);
let saved = saved_rules(), after = static_leases().by_mac;
let guarded = map(keys(guarded_macs(saved)), function(mac) { return after[mac].ip; });
printf('%J', { preview:preview, stale:stale, after:after, nft:nft_config(guarded, 'br-lan', false) });`);
		assert.ok(result.preview.every(device => !device.guarded));
		assert.equal(result.preview[0].foreign_lease, true);
		assert.equal(result.preview[2].suggested_ip, '192.168.8.4');
		assert.equal(result.stale.ok, false);
		assert.match(result.stale.error, /DHCP/);
		assert.equal(result.after['00:11:22:33:44:55'].name, 'TV (Room №1) +');
		assert.equal(result.after['10:20:30:40:50:60'].name, 'Планшет');
		assert.equal(result.after['FC:D2:02:D3:28:63'].name, 'Планшет');
		assert.match(result.nft, /elements = \{ 192\.168\.8\.2, 192\.168\.8\.3, 192\.168\.8\.4 \}/);
	});

	test('lost destinations block only named devices, keeping guards, reservations and priority across reloads', t => {
		const result = run(t, `config zarap main
config ruleset rs_1
	option url 'https://example.test/one.srs'
config rule
	list domain keep.test
	option target direct
config rule
	list client '00:11:22:33:44:55'
	list client '10:20:30:40:50:60'
	list rule_set rs_1
	list port 443
	option network udp
	option target out_1
config rule
	list port 80
	option target direct`, `config dnsmasq dns
config host managed
	option mac '00:11:22:33:44:55'
	option ip '192.168.1.50'
	option name tv
	option zarap_managed 1
config host foreign
	option mac '10:20:30:40:50:60'
	option ip '192.168.1.61'
	option name tablet`, `
let before = static_leases().by_mac, policy = saved_policy(), clients = [], ips = {};
for (let mac in guarded_macs(policy.rules)) {
	let lease = before[mac];
	ips[mac] = lease.ip;
	push(clients, { mac:mac, ip:lease.ip, name:lease.name, section:lease.section, foreign_lease:!lease.managed });
}
apply(true, false, policy.rules, policy.rulesets, clients);
let saved = saved_policy();
apply(false, false, saved.rules, saved.rulesets, clients);
let guarded = keys(guarded_macs(saved_rules())), after = static_leases().by_mac;
printf('%J', {
	legacy: policy.legacy, saved:saved, off:saved_policy(), before:before, after:after,
	guarded:guarded, route:device_routing(clients[0].mac, saved.rules, 'direct'),
	nft:nft_config(map(guarded, function(mac) { return after[mac].ip; }), 'br-lan', false),
	xray:rule_jsons(saved.rules[1], ips, {}, null)
});`);
		const macs = ['00:11:22:33:44:55', '10:20:30:40:50:60'];
		assert.deepEqual(result.legacy, { lists: ['rs_1'], trimmed: [], blocked: [2], dropped: 0 });
		assert.deepEqual(result.guarded, macs);
		assert.match(result.nft, /set zarap_guarded_v4 \{\s+type ipv4_addr\s+elements = \{ 192\.168\.1\.50, 192\.168\.1\.61 \}/);
		assert.match(result.nft, /ip saddr @zarap_guarded_v4 reject/);
		assert.deepEqual(result.after, result.before);
		assert.deepEqual(result.off, result.saved);
		assert.deepEqual(result.saved.rulesets, []);
		assert.deepEqual(result.route, { target: 'block', partial: [1] });
		assert.deepEqual(result.xray, [{
			type: 'field', inboundTag: ['zarap-tproxy'], source: ['192.168.1.50/32', '192.168.1.61/32'], outboundTag: 'block'
		}]);
	});
});
