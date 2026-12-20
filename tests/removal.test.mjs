import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { PACKAGE_ROOT } from './ucode_helper.mjs';

const makefile = readFileSync(join(PACKAGE_ROOT, 'Makefile'), 'utf8');
function run(t, options = {}, hook = 'prerm') {
	const dir = mkdtempSync(join(tmpdir(), 'zarap-remove-'));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	const rules = join(dir, '90-zarap.nft');
	writeFileSync(rules, 'generated rules');
	const script = makefile.split('define Package/luci-app-zarap/' + hook + '\n')[1].split('\nendef')[0]
		.replaceAll('$$', () => '$').replaceAll('/etc/nftables.d/', dir + '/')
		.replaceAll('/etc/init.d/', 'service ');
	const result = spawnSync('/bin/sh', ['-s'], { encoding: 'utf8', env: { PATH: '/usr/bin:/bin', ...options },
		input: `
service() {
	echo "$*"
	if [ "$1" = firewall ]; then
		[ ! -f "${rules}" ] && [ -z "$FAIL" ] || return 1
	fi
}
uci() {
	shift
	case "$*" in
		'get xray.config.conffiles') echo "$FILES" ;;
		'get xray.config.confdir') echo "$CONFDIR" ;;
		'get zarap.main.ipv6_taken') echo 1 ;;
		'get zarap.main.saved_ra') echo server ;;
		get*) return 1 ;;
		*) echo "$*" ;;
	esac
}
${script}` });
	return { code: result.status, log: result.stdout, retained: existsSync(rules) };
}

test('removal releases firewall before IPv6, stops only managed Xray and reloads RPC after removal', t => {
	const managed = { FILES: '/etc/zarap/xray.json' };
	const done = run(t, managed);
	assert.equal(done.code, 0);
	assert.equal(done.retained, false);
	assert.match(done.log, /firewall reload[\s\S]*set xray.enabled.enabled=0[\s\S]*xray stop[\s\S]*set dhcp.lan.ra=server/);
	for (const params of [{ FILES: '/other.json' }, { ...managed, CONFDIR: '/custom' }])
		assert.doesNotMatch(run(t, params).log, /xray/);
	assert.equal(run(t, {}, 'postrm').log, 'rpcd reload\n');
});

test('failed reload restores include and upgrade leaves services and settings alone', t => {
	assert.deepEqual(run(t, { FAIL: 'yes' }), { code: 1, log: 'firewall reload\n', retained: true });
	for (const env of [{ PKG_UPGRADE: '1' }, { IPKG_INSTROOT: '/image' }])
		assert.deepEqual(run(t, env), { code: 0, log: '', retained: true });
});
