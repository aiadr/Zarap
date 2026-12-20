import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import {
	execQuiet, findUcode, liftConstants, liftMany, readBackend, runUcode, whichBin
} from './ucode_helper.mjs';

const UBUS_STUB = `
function connect() {
	return {
		call: function(object, method) {
			return {
				'ipv4-address': [ { address: '192.168.10.1', mask: 24 } ],
				'ipv6-prefix': [ { address: 'fd00:abcd::', mask: 64 } ]
			};
		},
		disconnect: function() {}
	};
}
`;

const leases = [
	{ ip: '192.168.10.167', mac: '00:11:22:33:44:55' },
	{ ip: '192.168.10.42', mac: '10:AB:3C:D4:5E:F0' }
];
const GUARDED = JSON.stringify(leases);
const LAN = "'br-lan'";

function resolveNft() {
	const nft = whichBin('nft') || '/usr/sbin/nft';
	if (!existsSync(nft))
		return { skip: 'no nft binary available' };
	const isRoot = typeof process.getuid === 'function' && process.getuid() === 0;
	const prefix = isRoot ? [] : ['sudo', '-n'];
	if (prefix.length && !whichBin('sudo'))
		return { skip: 'nft needs privileges and sudo is absent' };
	const cmd = [...prefix, nft];
	const dir = mkdtempSync(join(tmpdir(), 'zarap-nft-'));
	const probe = join(dir, 'probe.nft');
	try {
		writeFileSync(probe, 'table inet zarap_probe {\n}\n', 'utf8');
		const done = execQuiet(cmd[0], [...cmd.slice(1), '-c', '-f', probe]);
		if (done.status !== 0)
			return { skip: `cannot run nft: ${(done.stderr || '').trim()}` };
		return { cmd };
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
}

const ucode = findUcode();
const nftInfo = ucode ? resolveNft() : { skip: 'no ucode interpreter available' };

describe('nft_rules', { skip: !ucode && 'no ucode interpreter available' }, () => {
	const source = readBackend();
	const constants = liftConstants(source, ['const CAPTURE_PORT', 'const MARK ', 'const CLIENT_DNS_PORT']);
	const prelude = `${UBUS_STUB}${constants}\n${liftMany(source, [
		'valid_ipv4', 'network_v4', 'v4_covered', 'nft_set', 'direct_networks', 'nft_config'
	])}`;
	const [nftBin, ...nftPrefix] = nftInfo.cmd || [];

	function runNft(args) {
		return execQuiet(nftBin, [...nftPrefix, ...args]);
	}

	function runNftFile(text, extraArgs = []) {
		const dir = mkdtempSync(join(tmpdir(), 'zarap-nft-'));
		const file = join(dir, 'rules.nft');
		try {
			writeFileSync(file, text, 'utf8');
			return runNft([...extraArgs, '-f', file]);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	}

	function generate(guarded = GUARDED, proxying = 'true', lan = LAN, dns = []) {
		return runUcode(ucode, `${prelude}\nprint(nft_config(${guarded}, ${lan}, ${proxying}, ${JSON.stringify(dns)}));\n`);
	}

	const dnsClients = leases;

	function firewallReady(enabled, chains, clients = dnsClients) {
		const script = `
${constants}
let chains = ${JSON.stringify(chains)};
function capture(cmd) {
	for (let name, output in chains)
		if (index(cmd, 'zarap_' + name) >= 0)
			return { code: 0, output: output };
	return { code: 1, output: '' };
}
${liftMany(source, ['dns_rule_members', 'client_dns_firewall'])}
printf('%J', client_dns_firewall(${enabled}, ${JSON.stringify(clients)}));`;
		return JSON.parse(runUcode(ucode, script));
	}

	test('live DNS guards match complete IP/MAC pairs and the enabled state', () => {
		const chains = enabled => Object.fromEntries([...generate(GUARDED, String(enabled), LAN, dnsClients)
			.matchAll(/chain zarap_(\w+) \{([\s\S]*?)\n\}/g)].map(m => [m[1], m[2].toLowerCase()]));
		const on = chains(true), off = chains(false);
		assert.equal(firewallReady(true, on), true);
		assert.equal(firewallReady(false, off), true);
		assert.equal(firewallReady(false, on), false);
		assert.equal(firewallReady(false, { ...off, dns_redirect: on.dns_redirect }), false);
		assert.equal(firewallReady(false, { prerouting: on.prerouting }), false);
		assert.equal(firewallReady(true, off), false);
		for (const name of ['prerouting', 'dns_redirect', 'dns_guard']) {
			const swapped = on[name].replace('192.168.10.42 . 10:ab', '192.168.10.167 . 10:ab');
			assert.equal(firewallReady(true, { ...on, [name]: swapped }), false, name);
		}
		for (const ip of ['192.168.10.4', '192.168.10.43', '']) {
			const changed = [dnsClients[0], { ...dnsClients[1], ip }];
			assert.equal(firewallReady(true, on, changed), false);
			assert.equal(firewallReady(false, off, changed), false);
		}
	});

	function leaseGuardReady(chain, clients) {
		const guarded = Object.fromEntries(clients.map(c => [c.mac, true]));
		const addresses = Object.fromEntries(clients.map(c => [c.mac, c.ip]));
		return JSON.parse(runUcode(ucode, [
			liftMany(source, ['lease_guard_matches']),
			"printf('%J', lease_guard_matches(" + [chain, guarded, addresses].map(v => JSON.stringify(v)).join(',') + '));'
		].join('\n')));
	}

	test('guard compares complete pairs and both drop lists with current DHCP reservations', () => {
		const chain = generate().split('chain zarap_prerouting')[0];
		assert.ok(leaseGuardReady(chain.replaceAll(', ', ',\n\t'), [...leases].reverse()));
		const swapped = leases.map((c, i) => ({ mac: c.mac, ip: leases[1 - i].ip }));
		assert.equal(leaseGuardReady(chain, swapped), false);
		assert.equal(leaseGuardReady(chain, leases.slice(1)), false);
		assert.equal(leaseGuardReady(chain, [leases[0], { mac: leases[1].mac }]), false);
		assert.equal(leaseGuardReady(chain.replace('10:AB:3C:D4:5E:F0 } drop', '10:AB:3C:D4:5E:F1 } drop'), leases), false);
		assert.equal(leaseGuardReady(chain.replace('192.168.10.42 } drop', '192.168.10.4 } drop'), leases), false);
	});

	test('runtime accepts nft output for singleton and multiple DNS and lease guards', { skip: nftInfo.skip }, () => {
		const table = ['inet', 'zarap_dns_test_' + process.pid];
		for (const clients of [dnsClients.slice(1), dnsClients]) {
			for (const enabled of [true, false]) {
				// Install DNS and lease guards on a fictitious interface in an isolated table.
				const text = generate(JSON.stringify(clients), String(enabled), "'zarap-test0'", clients);
				const dns = text.slice(text.indexOf('chain zarap_'), text.indexOf('chain zarap_killswitch_forward'))
					.split('\n').filter(line => !line.includes('@zarap_direct_v4') && !line.includes('tproxy ip')).join('\n');
				const added = runNftFile(`table ${table.join(' ')} {\n${dns}\n}\n`);
				assert.equal(added.status, 0, added.stderr);
				try {
					const chains = {};
					for (const name of enabled ? ['prerouting', 'dns_guard', 'dns_redirect'] : ['prerouting']) {
						const live = runNft(['-n', 'list', 'chain', ...table, 'zarap_' + name]);
						assert.equal(live.status, 0, live.stderr);
						chains[name] = live.stdout;
					}
					assert.ok(firewallReady(enabled, chains, clients), JSON.stringify(chains));
					const guard = runNft(['-n', 'list', 'chain', ...table, 'zarap_lease_guard']);
					assert.equal(guard.status, 0, guard.stderr);
					assert.ok(leaseGuardReady(guard.stdout, clients), guard.stdout);
				} finally {
					runNft(['delete', 'table', ...table]);
				}
			}
		}
	});

	test('client DNS skips TProxy and must be redirected or dropped, including when disabled', () => {
		for (const enabled of [true, false]) {
			const rules = generate(GUARDED, String(enabled), LAN, dnsClients);
			assert.equal(rules.includes('redirect to :7894'), enabled);
			assert.equal(rules.includes('priority dstnat - 5'), enabled);
			assert.equal(rules.includes('priority dstnat + 5'), enabled);
			assert.equal(rules.includes('ct status dnat ct original proto-dst 53 return'), enabled);
			assert.match(rules, /th dport 7894 meta mark != 0x5a52 drop/);
			assert.match(rules, /ether saddr .*th dport 53 drop/);
			assert.match(rules, /ip saddr .*th dport 53 drop/);
			assert.ok(rules.indexOf('th dport 53 drop') < rules.indexOf('ip daddr @zarap_direct_v4 return'));
		}
		assert.ok(!generate().includes('7894'));
	});

	function check(ruleset) {
		return runNftFile(`table inet zarap_check {\n${ruleset}}\n`, ['-c']);
	}

	test('nftables accepts DNS redirect and fail-closed rules', { skip: nftInfo.skip }, () => {
		for (const enabled of [true, false]) {
			const done = check(generate(GUARDED, String(enabled), LAN, dnsClients));
			assert.equal(done.status, 0, done.stderr);
		}
	});

	test('nftables accepts the generated ruleset', { skip: nftInfo.skip }, () => {
		const off = check(generate(GUARDED, 'false'));
		assert.equal(off.status, 0, off.stderr);
		const done = check(generate());
		assert.equal(done.status, 0, done.stderr);
	});

	test('nftables accepts a ruleset with no guarded devices', { skip: nftInfo.skip }, () => {
		const done = check(generate('[]'));
		assert.equal(done.status, 0, done.stderr);
	});

	test('a set declaration does not clear an existing set', { skip: nftInfo.skip }, () => {
		const table = ['inet', 'zarap_selftest'];
		const populated =
			'table inet zarap_selftest {\n\tset clients {\n' +
			'\t\ttype ipv4_addr\n\t\telements = { 192.168.10.176 }\n\t}\n}\n';
		const declared =
			'table inet zarap_selftest {\n\tset clients {\n' +
			'\t\ttype ipv4_addr\n\t}\n}\n';

		function elements() {
			const done = runNft(['list', 'set', ...table, 'clients']);
			assert.equal(done.status, 0, done.stderr);
			return done.stdout;
		}

		runNft(['delete', 'table', ...table]);
		try {
			assert.equal(runNftFile(populated).status, 0);
			assert.ok(elements().includes('192.168.10.176'));
			assert.equal(runNftFile(declared).status, 0);
			assert.ok(elements().includes('192.168.10.176'),
				'nft cleared the set; the explicit flush may be redundant now');
			runNft(['flush', 'set', ...table, 'clients']);
			assert.ok(!elements().includes('192.168.10.176'));
		} finally {
			runNft(['delete', 'table', ...table]);
		}
	});

	test('the sync script is a valid nft transaction', { skip: nftInfo.skip }, () => {
		const stubs = `${UBUS_STUB}
let captured = '';
function writefile(path, text) { captured = text; return length(text); }
function capture(command) { print(captured); return { code: 0, output: '' }; }
function unlink(path) { return true; }
const NFT_SYNC = '/tmp/zarap-nft-sync.conf';
`;
		const rendered = runUcode(
			ucode,
			`${stubs}\n${liftMany(source, ['valid_ipv4', 'network_v4', 'v4_covered', 'direct_networks', 'sync_live_sets'])}\nsync_live_sets(${JSON.stringify(leases.map(client => client.ip))});\n`
		);

		assert.ok(rendered.includes('flush set inet fw4 zarap_guarded_v4'));
		assert.ok(rendered.includes('192.168.10.167'));
		assert.ok(!rendered.includes('192.168.10.0/24'));

		const table = ['inet', 'zarap_selftest'];
		const setup =
			'table inet zarap_selftest {\n' +
			'\tset zarap_guarded_v4 { type ipv4_addr\n\t}\n' +
			'\tset zarap_direct_v4 { type ipv4_addr\n\t\tflags interval\n\t}\n' +
			'\tset zarap_direct_v6 { type ipv6_addr\n\t\tflags interval\n\t}\n}\n';

		runNft(['delete', 'table', ...table]);
		try {
			assert.equal(runNftFile(setup).status, 0);
			const done = runNftFile(rendered.replaceAll('inet fw4', 'inet zarap_selftest'));
			assert.equal(done.status, 0, done.stderr);
		} finally {
			runNft(['delete', 'table', ...table]);
		}
	});

	test('generated sets carry the guarded addresses', () => {
		const ruleset = generate();
		assert.ok(ruleset.includes('192.168.10.167'));
		assert.ok(!ruleset.includes('192.168.10.0/24'));
		assert.ok(ruleset.includes('192.168.0.0/16'));
	});

	test('tproxy and kill switch rules are present', () => {
		const ruleset = generate();
		assert.ok(ruleset.includes('iifname "br-lan" meta l4proto { tcp, udp }'));
		assert.ok(ruleset.includes('tproxy ip to 127.0.0.1:7893'));
		assert.ok(ruleset.includes('ip saddr @zarap_guarded_v4 reject'));
	});

	test('switching the proxy off keeps the kill switch', () => {
		const ruleset = generate(GUARDED, 'false');
		assert.ok(!ruleset.includes('tproxy ip to'));
		assert.ok(!ruleset.includes('meta mark set'));
		assert.ok(ruleset.includes('ip saddr @zarap_guarded_v4 reject'));
		assert.ok(ruleset.includes('192.168.10.167'));
	});

	test('all guarded pairs must match before TProxy, independent of the DNS subset', () => {
		for (const on of [true, false]) {
			const rules = generate(GUARDED, String(on), LAN, leases.slice(0, 1));
			const guard = rules.split('chain zarap_lease_guard {')[1].split('\n}')[0];
			assert.match(guard, /ip saddr \. ether saddr .*192\.168\.10\.167 \. 00:11:22:33:44:55, 192\.168\.10\.42 \. 10:AB:3C:D4:5E:F0 .*return/);
			assert.match(guard, /return[\s\S]*ether saddr .*10:AB:3C:D4:5E:F0 .*drop[\s\S]*ip saddr .*192\.168\.10\.42 .*drop/);
			const jump = rules.indexOf('iifname "br-lan" meta nfproto ipv4 jump zarap_lease_guard');
			assert.ok(jump > rules.indexOf('ip daddr @zarap_direct_v4 return'));
			if (on) assert.ok(jump < rules.indexOf('tproxy ip to'));
			else assert.ok(!rules.includes('tproxy ip to'));
		}
		assert.ok(!generate('[]').includes('zarap_lease_guard'));
	});

	test('ipv6 is barred for the whole lan', () => {
		for (const guarded of ['[]', GUARDED]) {
			const ruleset = generate(guarded);
			assert.ok(ruleset.includes('iifname "br-lan" ether type ip6 reject'));
			assert.ok(!ruleset.includes('ip6 saddr'));
			assert.ok(!ruleset.includes('zarap_guarded_mac'));
		}
	});

	test('an unguarded device is absent from the kill switch', () => {
		const ruleset = generate(JSON.stringify(leases.slice(0, 1)));
		assert.ok(ruleset.includes('192.168.10.167'));
		assert.ok(!ruleset.includes('192.168.10.42'));
	});
});
