import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { findUcode, liftMany, readBackend, runUcodeJson } from './ucode_helper.mjs';

const ucode = findUcode();

describe('runtime_check', { skip: !ucode && 'no ucode interpreter available' }, () => {
	const body = liftMany(readBackend(), [
		'guarded_macs', 'tproxy_pid', 'client_dns_listening', 'lease_guard_matches', 'check_runtime', 'restart_xray_checked'
	]);

	function runCheck(appearsAt, waitSeconds, {
		enabled = true, nftCode = 0, dns = false, udpAt = 1, restart = false,
		oldUntil = 0, wrongPid = false, runningAt = 1, configOk = true, lease = null
	} = {}) {
		const stubs = `
const CAPTURE_PORT = 7893, CLIENT_DNS_PORT = 7894, LISTENER_WAIT = ${waitSeconds};
let probes = 0, sleeps = 0, started = ${!restart};
let lease = ${JSON.stringify(lease)};
function saved_rules() { return lease ? [{ clients: ['00:11:22:33:44:55'] }] : []; }
function saved_full_tunnel_dns() { return ''; }
function lease_addresses() { return { '00:11:22:33:44:55': lease }; }
function client_dns_plan() { return ${dns ? '[{}]' : '[]'}; }
function client_dns_firewall() { return true; }
function client_dot_configured() { return ${configOk}; }
function capture(command) {
	if (index(command, 'zarap_lease_guard') >= 0)
		return { code: 0, output: 'table inet fw4 { chain zarap_lease_guard { ip saddr . ether saddr 192.168.1.4 . 00:11:22:33:44:55 return ether saddr 00:11:22:33:44:55 drop ip saddr 192.168.1.4 drop } }' };
	if (index(command, ':7893') >= 0) {
		if (started) probes++;
		let old = !started || probes <= ${oldUntil};
		return { code: 0, output: old || probes >= ${appearsAt}
			? 'tcp LISTEN 0 0 *:7893 users:(("xray",pid=' + (old ? '1' : '12') + ',fd=7))'
			: '' };
	}
	if (index(command, ':7894') >= 0) {
		let tcp = 'tcp LISTEN 0 0 *:7894 users:(("xray",pid=12,fd=8))';
		let udp = 'udp UNCONN 0 0 *:7894 users:(("xray",pid=${wrongPid ? 123 : 12},fd=9))';
		return { code: 0, output: probes >= ${udpAt} ? tcp + '\\n' + udp : tcp };
	}
	die('unexpected capture');
}
function system(command) {
	if (type(command) == 'array' && command[1] == 'restart') started = true;
	if (type(command) == 'array' && command[1] == 'running') return sleeps + 1 >= ${runningAt} ? 0 : 1;
	if (type(command) == 'array' && command[0] == '/bin/sleep') sleeps++;
	if (index(command, 'zarap_killswitch_forward') >= 0 ||
		index(command, 'zarap_prerouting') >= 0)
		return ${nftCode};
	return 0;
}
`;
		const call = restart ? 'restart_xray_checked()' : `check_runtime(${enabled}, ${waitSeconds})`;
		return runUcodeJson(ucode,
			`${stubs}\n${body}\nlet health = ${call}; printf('%J', { health: health, probes: probes, sleeps: sleeps });\n`);
	}

	test('restart ignores the previous Xray and waits for UDP after TCP within one deadline', () => {
		const ready = runCheck(2, 5, { dns: true, restart: true, oldUntil: 1, udpAt: 4 });
		assert.equal(ready.health.ok, true);
		assert.equal(ready.sleeps, 3);
		const old = runCheck(1, 2, { restart: true, oldUntil: 4 });
		assert.equal(old.health.ok, false);
		assert.equal(old.sleeps, 2);
		const late = runCheck(3, 3, { dns: true, restart: true, udpAt: 5 });
		assert.equal(late.health.client_dns, false);
		assert.equal(late.health.ok, false);
		assert.equal(late.sleeps, 3);
	});

	test('the same Xray must own the TProxy and DNS sockets', () => {
		assert.equal(runCheck(1, 0, { dns: true, wrongPid: true }).health.ok, false);
		assert.equal(runCheck(1, 0, { dns: true, configOk: false }).health.ok, false);
		assert.equal(runCheck(1, 0, { dns: true, udpAt: 2 }).health.ok, false);
		assert.equal(runCheck(1, 0, { dns: true }).health.ok, true);
		assert.equal(runCheck(1, 3, { dns: true, runningAt: 3 }).sleeps, 2);
	});

	test('waiting finds a listener that is still binding', () => {
		const result = runCheck(3, 5);
		assert.equal(result.health.listener, true);
		assert.equal(result.health.ok, true);
	});

	test('the same service fails the check without waiting', () => {
		const result = runCheck(3, 0);
		assert.equal(result.health.listener, false);
		assert.equal(result.health.ok, false);
		assert.equal(result.probes, 1);
	});

	test('an immediate listener costs no extra probe', () => {
		const result = runCheck(1, 5);
		assert.equal(result.health.listener, true);
		assert.equal(result.probes, 1);
	});

	test('a manual DHCP change invalidates the reported firewall state even without dedicated DNS', () => {
		for (const enabled of [true, false]) {
			assert.ok(runCheck(1, 0, { enabled, lease: '192.168.1.4' }).health.ok);
			const { health } = runCheck(1, 0, { enabled, lease: '192.168.1.42' });
			assert.equal(health.firewall, false);
			assert.equal(health.ok, false);
		}
	});

	test('the firewall state is reported with the proxy switched off', () => {
		const result = runCheck(99, 0, { enabled: false });
		assert.equal(result.health.firewall, true);
		assert.equal(result.health.running, false);
		assert.equal(result.health.routing, false);
	});

	test('a missing chain is reported with the proxy switched off', () => {
		const result = runCheck(99, 0, { enabled: false, nftCode: 1 });
		assert.equal(result.health.firewall, false);
	});

	test('waiting is bounded when the port never opens', () => {
		const result = runCheck(99, 3);
		assert.equal(result.health.listener, false);
		assert.equal(result.probes, 4);
	});
});
