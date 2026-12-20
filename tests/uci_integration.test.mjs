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
		'const CLIENT_DNS_DEFAULT', 'const TUNNEL_DEFAULT', 'const RULESET_INTERVAL_DEFAULT', 'const BOOTSTRAP_SCHEMES'
	]) + '\n' + liftMany(source, [
		'normalize_mac', 'valid_ipv4', 'normalize_domain', 'normalize_cidr', 'normalize_port',
		'valid_ruleset_tag', 'dns_routes', 'dns_domain_tags', 'dnsmasq_section',
		'dnsmasq_take_over', 'dnsmasq_hand_back', 'dns_forward_entries', 'uci_list',
		'configure_dnsmasq', 'configure_uci', 'saved_rules', 'saved_rulesets',
		'guarded_macs', 'saved_bootstrap', 'saved_tunnel_dns', 'static_leases',
		'conditional_rule', 'device_routing', 'xray_domains', 'rule_jsons', 'nft_set', 'nft_config',
		'result_error', 'input_error', 'parse_resolver', 'parse_bootstrap', 'parse_tunnel_dns', 'parse_full_tunnel_dns',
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
function apply(enabled, resolve_all, rules, sets, clients, dot) {
	let u = cursor();
	configure_uci(u, [], rules, 'direct', enabled, clients || [], sets, 'direct', '1d',
		'udp://192.0.2.1', resolve_all, 'tcp://192.0.2.2', dot);
	for (let name in ['zarap', 'dhcp', 'xray'])
		if (!u.commit(name)) die('commit failed: ' + name);
	let c = cursor();
	return { dns: c.get_all('dhcp', 'dns'), lan: c.get_all('dhcp', 'lan'), main: c.get_all('zarap', 'main') };
}
${script}`);
	}

	test('repeated applies preserve absent IPv6 settings, explicit values and existing snapshots', t => {
		for (const [main, lan, saved] of [
			['', '', {}],
			['', 'option ra server\noption dhcpv6 disabled', { saved_ra: 'server', saved_dhcpv6: 'disabled' }],
			['option ipv6_taken 1\noption saved_ndp relay', 'option ndp disabled\noption ra disabled\noption dhcpv6 disabled', { saved_ndp: 'relay' }]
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

	test('full-tunnel DoT is stored separately and rejects cleartext even when disabled', t => {
		const result = run(t, "config zarap 'main'", "config dnsmasq 'dns'", `
let first = apply(true, false, [], []);
let again = apply(false, false, [], [], [], 'tls://9.9.9.9:8853#dns.quad9.net');
let invalid = validate_request({ full_tunnel_dns:'udp://9.9.9.9' }, false);
printf('%J', [first.main, again.main, invalid]);`);
		assert.equal(result[0].full_tunnel_dns, 'tls://1.1.1.1:853#one.one.one.one');
		assert.equal(result[1].full_tunnel_dns, 'tls://9.9.9.9:8853#dns.quad9.net');
		assert.equal(result[1].tunnel_dns, 'tcp://192.0.2.2');
		assert.match(result[2].error, /DoT/);
	});

	test('validates both DNS settings even when saving a disabled configuration', t => {
		const result = run(t, `config zarap main
	option bootstrap_dns 'tls://192.0.2.1#resolver.test'
	option tunnel_dns 'https://192.0.2.2#resolver.test'`, 'config dnsmasq dns', `
let args = { bootstrap_dns:saved_bootstrap(), tunnel_dns:saved_tunnel_dns(), resolve_all:true };
let off = validate_request(args, false);
let on = validate_request(args, true);
args.bootstrap_dns = 'udp://192.0.2.3';
printf('%J', [off, on, validate_request(args, false)]);`);
		assert.match(result[0].error, /DoT/);
		assert.match(result[1].error, /DoT/);
		assert.match(result[2].error, /#имя/);
	});

	test('Stop restores DNS and disables both services without rewriting leases or Xray', t => {
		const result = run(t, 'config zarap main', "config dnsmasq dns\n list server '8.8.8.8'", `
let mac = '00:11:22:33:44:55';
apply(true, true, [{ clients:[mac], target:'out_1' }], [], [{ mac:mac, ip:'192.168.8.9', name:'Laptop' }]);
let calls = [], nft;
const NFT_TMP = 'tmp', NFT_CONFIG = 'rules', NFT_CHECK = 'check', CLIENT_DNS_PORT = 7894;
function lan_device() { return 'br-lan'; }
function writefile(path, text) { if (path == NFT_TMP) nft = text; return length(text); }
function readfile(path) { return null; }
function rename(from, to) { return from == NFT_TMP && to == NFT_CONFIG; }
function unlink(path) {}
function system(cmd) { push(calls, cmd[0] + ' ' + cmd[1]); return 0; }
function stage_uci(fn) {
	let u = cursor();
	if (!fn(u)) die('staging failed');
	for (let name in ['zarap', 'dhcp', 'xray']) if (!u.commit(name)) die(name);
	return { ok:true };
}
function activate_uci_candidate() { return true; }
function sync_live_sets(ips) { return { ok:ips[0] == '192.168.8.9' }; }
function live_clients_match() { return true; }
function check_runtime(enabled) { return { ok:!enabled, firewall:true }; }
${liftMany(source, ['lease_addresses', 'client_dns_plan', 'stage_firewall', 'unmanaged_xray', 'activate_candidate', 'stop_configuration'])}
let stopped = stop_configuration();
let c = cursor();
printf('%J', { stopped:stopped, nft:nft, calls:calls, lease:lease_addresses()[mac],
	main:c.get_all('zarap','main'), xray:c.get('xray','enabled','enabled'), dns:c.get_all('dhcp','dns') });`);
		assert.equal(result.stopped.kill_switch, true);
		assert.deepEqual(result.calls, ['/usr/sbin/nft -c', '/etc/init.d/dnsmasq restart',
			'/etc/init.d/firewall reload', '/etc/init.d/xray stop', '/etc/init.d/zarap stop']);
		assert.deepEqual(result.dns.server, ['8.8.8.8']);
		assert.equal(result.main.enabled, '0');
		assert.equal(result.main.resolve_all, '1');
		assert.equal(result.xray, '0');
		assert.equal(result.lease, '192.168.8.9');
		assert.doesNotMatch(result.nft, /tproxy ip to|redirect to/);
		assert.match(result.nft, /th dport 53 drop/);
		assert.match(result.nft, /ip saddr @zarap_guarded_v4 reject/);
		assert.match(result.nft, /jump zarap_lease_guard/);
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

	test('reuses the marked DNS snapshot across reloads', t => {
		const result = run(t, `config zarap main
	option enabled 1
	option resolve_all 1
	option dns_taken 1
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

	test('round-trips shared DAT categories without changing order, targets or client guards', t => {
		const [policy, saved, disk] = run(t, `config zarap main
config ruleset rs_4
	option label 'Domains'
	option kind geosite
	option url 'https://example.test/site.dat'
config rule
	list client '10:20:30:40:50:60'
	list rule_set 'rs_4:openai'
	list rule_set 'rs_4:youtube'
	option target block
config rule
	list rule_set 'rs_4:youtube'
	option target direct`, 'config dnsmasq dns', `
let policy = { rules:saved_rules(), rulesets:saved_rulesets() };
apply(false, false, policy.rules, policy.rulesets);
printf('%J', [policy, { rules:saved_rules(), rulesets:saved_rulesets() }, cursor().get_all('zarap', 'rs_4')]);`);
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
let guarded = map(keys(guarded_macs(saved)), function(mac) { return after[mac]; });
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

	test('blocked devices keep their guards, leases and priority across reloads', t => {
		const result = run(t, `config zarap main
config rule
	list domain keep.test
	option target direct
config rule
	list client '00:11:22:33:44:55'
	list client '10:20:30:40:50:60'
	option target block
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
let before = static_leases().by_mac, rules = saved_rules(), clients = [], ips = {};
for (let mac in guarded_macs(rules)) {
	let lease = before[mac];
	ips[mac] = lease.ip;
	push(clients, { mac:mac, ip:lease.ip, name:lease.name, section:lease.section, foreign_lease:!lease.managed });
}
apply(true, false, rules, [], clients);
let saved = saved_rules();
apply(false, false, saved, [], clients);
let guarded = keys(guarded_macs(saved_rules())), after = static_leases().by_mac;
printf('%J', {
	saved:saved, off:saved_rules(), before:before, after:after,
	guarded:guarded, route:device_routing(clients[0].mac, saved, 'direct'),
	nft:nft_config(map(guarded, function(mac) { return after[mac]; }), 'br-lan', false),
	xray:rule_jsons(saved[1], ips, {}, null)
});`);
		const macs = ['00:11:22:33:44:55', '10:20:30:40:50:60'];
		assert.deepEqual(result.guarded, macs);
		assert.match(result.nft, /set zarap_guarded_v4 \{\s+type ipv4_addr\s+elements = \{ 192\.168\.1\.50, 192\.168\.1\.61 \}/);
		assert.match(result.nft, /ip saddr @zarap_guarded_v4 reject/);
		assert.deepEqual(result.after, result.before);
		assert.deepEqual(result.off, result.saved);
		assert.deepEqual(result.route, { target: 'block', partial: [1] });
		assert.deepEqual(result.xray, [{
			type: 'field', inboundTag: ['zarap-tproxy'], source: ['192.168.1.50/32', '192.168.1.61/32'], outboundTag: 'block'
		}]);
	});
});
