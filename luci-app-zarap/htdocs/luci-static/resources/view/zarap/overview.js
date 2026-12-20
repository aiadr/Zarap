'use strict';
'require dom';
'require rpc';
'require ui';
'require view';

const callStatus = rpc.declare({ object: 'zarap', method: 'status', params: [ 'include_macs' ] });
const callValidate = rpc.declare({ object: 'zarap', method: 'validate', params: [ 'outbounds', 'rules', 'rulesets', 'ruleset_detour', 'ruleset_interval', 'bootstrap_dns', 'resolve_all', 'tunnel_dns', 'full_tunnel_dns', 'clients', 'final' ] });
const callApply = rpc.declare({ object: 'zarap', method: 'apply', params: [ 'enabled', 'outbounds', 'rules', 'rulesets', 'ruleset_detour', 'ruleset_interval', 'bootstrap_dns', 'resolve_all', 'tunnel_dns', 'full_tunnel_dns', 'clients', 'final' ] });
const callRestart = rpc.declare({ object: 'zarap', method: 'restart' });
const callStop = rpc.declare({ object: 'zarap', method: 'stop' });
const callLogs = rpc.declare({ object: 'zarap', method: 'logs' });
const callInspectRuleset = rpc.declare({ object: 'zarap', method: 'inspect_ruleset', params: [ 'url', 'kind', 'outbounds', 'ruleset_detour', 'bootstrap_dns' ] });
const callRefreshRulesets = rpc.declare({ object: 'zarap', method: 'refresh_rulesets' });
const callUpdates = rpc.declare({ object: 'zarap', method: 'updates', params: [ 'refresh' ] });
const callUpdateComponent = rpc.declare({ object: 'zarap', method: 'update_component', params: [ 'name' ] });

function notify(result, successText) {
	if (result && result.ok) {
		ui.addNotification(null, E('p', {}, document.createTextNode(successText)), 'info');
		return true;
	}
	const titles = {
		input_error: _('Ошибка входных данных'),
		compatibility_error: _('Конфигурация несовместима'),
		startup_error: _('Ошибка запуска'),
		connection_error: _('Ошибка соединения')
	};
	// A failed ubus call does not reject: rpc.declare resolves with the bare
	// status code, which has no ok/error/kind and used to render as the
	// useless "Неизвестная ошибка".
	if (result == null || typeof result != 'object') {
		const status = typeof result == 'number'
			? '%s (%d)'.format(rpc.getStatusText(result), result)
			: _('роутер не ответил');
		ui.addNotification(null, E('p', {}, [
			E('strong', {}, _('Запрос к роутеру не выполнен') + ': '), status
		]), 'error');
		return false;
	}

	const title = titles[result && result.kind];
	const nodes = [ E('p', {}, [ title ? E('strong', {}, title + ': ') : '',
		document.createTextNode((result && result.error) || _('Неизвестная ошибка')) ]) ];
	// Backends attach the underlying tool output here; dropping it left the
	// user with a bare "unknown error" and nothing to act on.
	if (result && result.details)
		nodes.push(E('pre', {
			'style': 'max-height:12em;overflow:auto;white-space:pre-wrap;margin:.5em 0 0'
		}, document.createTextNode(result.details)));
	ui.addNotification(null, nodes, 'error');
	return false;
}

// Themes float .important buttons to the far edge, so on a narrow screen an
// action pair lands on two lines at opposite sides. A flex row keeps them
// together: float does not apply to flex items.
const ACTION_ROW = 'display:flex;flex-wrap:wrap;gap:.5em;justify-content:flex-end;align-items:center';

// LuCI is usually served over plain HTTP, where navigator.clipboard does not
// exist. Fall back to a detached textarea, which still works in that context.
function copyToClipboard(text) {
	if (window.isSecureContext && navigator.clipboard)
		return navigator.clipboard.writeText(text);

	const area = E('textarea', {
		'readonly': '',
		'style': 'position:fixed;top:-1000px;left:-1000px;opacity:0'
	});
	area.value = text;
	document.body.appendChild(area);
	area.select();
	area.setSelectionRange(0, text.length);
	let copied = false;
	try {
		copied = document.execCommand('copy');
	}
	catch (e) {
		copied = false;
	}
	document.body.removeChild(area);
	return copied ? Promise.resolve() : Promise.reject(new Error('execCommand'));
}

function statusPill(ok, yesText, noText) {
	return E('span', {
		'class': ok ? 'label success' : 'label warning',
		'style': 'display:inline-block;margin-right:.5em'
	}, document.createTextNode(ok ? yesText : noText));
}

const DEFAULT_DOT = 'tls://1.1.1.1:853#one.one.one.one';

// Everything the page is about to submit, held here rather than read back out
// of the DOM. Editing rules means rows appear, vanish and change places, and
// reading values off a table that is being rebuilt underneath does not survive
// that. Nothing here reaches the router until "Сохранить и применить".
const state = {
	enabled: false,
	outbounds: [],
	rules: [],
	rulesets: [],
	catalog: new Map(),
	hasAppliedSources: false,
	// Списки, которые уже лежат на роутере. Обновление идёт за ними, а не за
	// тем, что набрано на странице: xray-core использует то, что ему применили.
	appliedRulesets: '',
	// Через что скачивать списки — один выбор на все списки сразу: их источники
	// заблокированы там же, где и всё остальное, так что ответ у них общий.
	rulesetDetour: 'direct',
	// Общее расписание автообновления .dat-файлов в блоке geodata xray-core.
	rulesetInterval: '1d',
	// Чем резолвится адрес сервера из ссылки. Мимо туннеля — через туннель было
	// бы кругом, — и потому единственный запрос Zarap, который видит провайдер.
	bootstrapDns: 'local',
	// Резолвить ли имена всей сети через подключение. Меняет DNS дома, поэтому
	// выключено по умолчанию: существующая установка ничего не замечает.
	resolveAll: false,
	// Чем резолвятся имена, уезжающие в подключение.
	tunnelDns: 'https://1.1.1.1/dns-query',
	fullTunnelDns: DEFAULT_DOT,
	cache: { size: 0, free: 0 },
	// Сколько имён резолвится через прокси; считается роутером из применённых
	// правил, поэтому это состояние роутера, а не страницы.
	dns: { forwarded: 0 },
	final: 'direct',
	devices: [],
	appliedMacs: new Set(),
	// Whether the kill switch chains are loaded, reported by the router. Only
	// affects how a guarded device is labelled, never whether it is guarded.
	firewall: false
};

function rulesetSnapshot() {
	const refs = new Set(state.rules.flatMap(rule => rule.rule_sets || []));
	return JSON.stringify([ state.rulesets, Array.from(refs).sort() ]);
}

function loadState(status) {
	state.enabled = !!status.enabled;
	loadPolicy(status, false);
	state.catalog.clear();
	state.hasAppliedSources = (status.rulesets || []).some(source => source.in_use);
	for (const source of status.rulesets || [])
		if (source.size)
			state.catalog.set(source.url, source);
	state.appliedRulesets = rulesetSnapshot();
	state.appliedMacs = new Set(Object.keys(guardedMacs()));
	state.cache = status.cache || { size: 0, free: 0 };
	state.dns = status.dns || { forwarded: 0 };
	state.firewall = !!status.firewall;
	state.devices = (status.devices || []).map(device => Object.assign({}, device));
}

function loadPolicy(status, pending) {
	state.outbounds = (status.outbounds || []).map(function(outbound) {
		return {
			tag: outbound.tag,
			label: outbound.label || '',
			link: outbound.link || '',
			pending: pending
		};
	});
	// Every condition is carried: what an apply submits is this list, so one
	// dropped here would be a condition deleted from the router on the next save.
	state.rules = (status.rules || []).map(function(rule) {
		return {
			clients: (rule.clients || []).slice(),
			domains: (rule.domains || []).slice(),
			rule_sets: (rule.rule_sets || []).slice(),
			ip_cidr: (rule.ip_cidr || []).slice(),
			ports: (rule.ports || []).slice(),
			network: rule.network || '',
			target: rule.target
		};
	});
	// apply переписывает секции целиком, поэтому список уезжает обратно вместе
	// со всем остальным — и потерянный здесь набор был бы удалён с роутера.
	state.rulesets = (status.rulesets || []).map(function(ruleset) {
		return {
			tag: ruleset.tag,
			label: ruleset.label || '',
			url: ruleset.url || '',
			kind: ruleset.kind || 'geosite'
		};
	});
	state.rulesetDetour = status.ruleset_detour || 'direct';
	state.rulesetInterval = status.ruleset_interval != null ? status.ruleset_interval : '1d';
	state.bootstrapDns = status.bootstrap_dns || 'local';
	state.resolveAll = !!status.resolve_all;
	state.tunnelDns = status.tunnel_dns || 'https://1.1.1.1/dns-query';
	state.fullTunnelDns = status.full_tunnel_dns || DEFAULT_DOT;
	state.final = status.final || 'direct';
}

// Which devices the kill switch holds, worked out from the rules on this page
// rather than taken from status. The router only knows the rules it has already
// applied, so a device just added to an unsaved rule would otherwise get no
// address field — and the apply would then fail for the address it never let
// anyone enter.
function guardedMacs() {
	const macs = {};
	state.rules.forEach(function(rule) {
		(rule.clients || []).forEach(function(mac) { macs[mac] = true; });
	});
	return macs;
}

const IPV4_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function isIpv4(value) {
	const parts = IPV4_PATTERN.exec(String(value || '').trim());
	return !!parts && parts.slice(1).every(function(part) { return Number(part) <= 255; });
}

// A device a rule names has to carry an address, and one that never held a
// lease has none to show. The router offers a free one with the device list;
// put it in the field rather than leave an empty box that only fails on apply.
function fillSuggestedAddresses() {
	const guarded = guardedMacs();
	state.devices.forEach(function(device) {
		if (guarded[device.mac] && !String(device.ip || '').trim() && device.suggested_ip)
			device.ip = device.suggested_ip;
	});
}

// Devices a rule names that still have no address. The router refuses such an
// apply and can only name the MAC, so catch it here where the row is.
function devicesMissingAddress() {
	const guarded = guardedMacs();
	return state.devices.filter(function(device) {
		return guarded[device.mac] && !isIpv4(device.ip);
	});
}

// Everything the page can answer on its own before a round trip. A link left in
// the field was never turned into a connection, and the field is not what gets
// submitted — the list is — so it would be dropped without a word.
function linkAdded() {
	const field = document.querySelector('#zarap-link');
	if (field && field.value.trim()) {
		ui.addNotification(null, E('p', {}, _('Ссылка вставлена, но подключение ещё не добавлено: нажмите «Добавить» рядом с полем.')), 'error');
		selectTab('setup');
		field.focus();
		return false;
	}
	return true;
}

function readyToSend() {
	return linkAdded() && addressesReady();
}

// True when every device a rule names carries an address. Otherwise it says
// which one is short and puts the cursor in the field that takes it.
function addressesReady() {
	const missing = devicesMissingAddress();
	if (!missing.length)
		return true;

	ui.addNotification(null, E('p', {}, document.createTextNode(_('Устройству %s нужен статический IPv4-адрес из LAN-подсети: заполните поле «Статический IPv4» в таблице устройств.')
		.format(missing.map(function(device) { return deviceLabel(device.mac); }).join(', ')))), 'error');
	const field = document.querySelector('tr[data-mac="%s"] input[data-field="ip"]'.format(missing[0].mac));
	if (field) {
		field.scrollIntoView({ block: 'center' });
		field.focus();
	}
	return false;
}

// A rule that speaks about part of the traffic — a range, a port, a protocol —
// can never answer "where does this device go", only "where does some of it go".
function isConditional(rule) {
	return !!(rule.domains || []).length
		|| !!(rule.rule_sets || []).length
		|| !!(rule.ip_cidr || []).length
		|| !!(rule.ports || []).length
		|| !!rule.network;
}

// Where a device's traffic goes, in two parts, mirroring device_routing on the
// router: the target everything not covered by a narrower rule reaches, and the
// numbers of the rules that catch some of it on the way. Collecting stops at the
// first rule that takes the device whole — anything after it never sees it.
function deviceRouting(mac) {
	const partial = [];
	for (let index = 0; index < state.rules.length; index++) {
		const rule = state.rules[index];
		const clients = rule.clients || [];
		// A rule that names no device names every device.
		if (clients.length && clients.indexOf(mac) < 0)
			continue;
		if (isConditional(rule)) {
			partial.push(index + 1);
			continue;
		}
		return { target: rule.target, partial: partial };
	}
	return { target: state.final, partial: partial };
}

function isUsed(tag) {
	return state.final === tag
		|| state.rules.some(function(rule) { return rule.target === tag; });
}

function clientName(device) {
	const name = (device.name || '').trim();
	return name === 'Устройство ' + device.mac ? '' : name;
}

// Only devices named by a rule carry a lease and belong in apply.
function leasedClients() {
	const guarded = guardedMacs();
	return state.devices
		.filter(function(device) { return guarded[device.mac]; })
		.map(function(device) {
			return {
				mac: device.mac,
				name: clientName(device),
				ip: (device.ip || '').trim()
			};
		});
}

// The list as it stands, each connection with its link. Saved or added a moment
// ago, they go out the same way: one shape of a connection, no rule about what
// an empty link means.
function submittedOutbounds() {
	return state.outbounds.map(function(outbound) {
		return { tag: outbound.tag, label: outbound.label || '', link: outbound.link };
	});
}

// Connections are named by the page, because the page owns the list: a rule
// points at a connection by tag, so the tag has to exist as soon as the
// connection does, which is long before an apply. Lowest free number, so
// deleting one and adding another reuses it instead of counting up forever.
function allocateTag() {
	const taken = {};
	state.outbounds.forEach(function(outbound) { taken[outbound.tag] = true; });
	for (let number = 1; number <= 999; number++)
		if (!taken['out_' + number])
			return 'out_' + number;
	return '';
}

// Как и подключения, наборы называет страница: правило ссылается на набор по
// тегу, и тег обязан существовать раньше, чем набор доедет до роутера.
function allocateRulesetTag() {
	const taken = {};
	state.rulesets.forEach(function(ruleset) { taken[ruleset.tag] = true; });
	for (let number = 1; number <= 999; number++)
		if (!taken['rs_' + number])
			return 'rs_' + number;
	return '';
}

// Округление здесь, а не в форматной строке: %f у разных реализаций format
// ведёт себя по-разному, а число надо показать одинаково везде.
function formatBytes(value) {
	const size = Number(value || 0);
	if (size >= 1048576)
		return (size / 1048576).toFixed(1) + ' ' + _('МиБ');
	if (size >= 1024)
		return Math.round(size / 1024) + ' ' + _('КиБ');
	return size + ' ' + _('Б');
}

// Порог абсолютный, а не в процентах: на проверенном роутере /overlay — 44 МиБ,
// и 10 % от него кончились бы уже после первого geosite-набора.
const CACHE_WARNING = 8 * 1048576;

function targetLabel(target) {
	if (target === 'direct')
		return _('напрямую');
	if (target === 'block')
		return _('заблокировано');
	const match = state.outbounds.filter(function(outbound) {
		return outbound.tag === target;
	})[0];
	return match && match.label ? '%s (%s)'.format(match.label, target) : target;
}

const FOREIGN_LEASE_NOTE = _('Имя и адрес заданы вне Zarap. Измените их в статических записях DHCP.');

function bindField(device, field, placeholder) {
	const input = E('input', {
		'class': 'cbi-input-text', 'data-field': field,
		'value': device[field] || '', 'placeholder': placeholder
	});
	if (device.foreign_lease) {
		input.readOnly = true;
		input.title = FOREIGN_LEASE_NOTE;
	}
	else
		input.addEventListener('input', function() { device[field] = input.value; });
	return input;
}

// Where the device goes, and what catches part of it on the way. A single value
// stopped being true once rules could be limited by destination, and this column
// is the only answer to "what happens to this device" — so it must not round the
// answer off.
function routingCell(mac) {
	const routing = deviceRouting(mac);
	const label = document.createTextNode(targetLabel(routing.target));
	if (!routing.partial.length)
		return E('span', { 'data-field': 'target' }, label);
	return E('span', { 'data-field': 'target' }, [
		label,
		E('small', { 'data-field': 'partial' },
			document.createTextNode(' ' + _('кроме правил %s').format(routing.partial.join(', '))))
	]);
}

function deviceRow(device) {
	const unavailable = device.private_mac;
	const reason = unavailable ? _('Приватный MAC: отключите рандомизацию MAC на устройстве') : '';
	const guarded = !!guardedMacs()[device.mac];
	// Holds even with Zarap switched off: only deleting the rule that names a
	// device opens its direct path to the WAN.
	const killSwitch = state.firewall && guarded;
	return E('tr', {
		'class': 'tr', 'data-mac': device.mac, 'data-guarded': guarded ? '1' : '0'
	}, [
		E('td', { 'class': 'td' }, guarded
			? [ bindField(device, 'name', _('Имя устройства')) ]
			: document.createTextNode(device.name || '')),
		E('td', { 'class': 'td' }, document.createTextNode(device.mac)),
		E('td', { 'class': 'td' }, guarded
			? [ bindField(device, 'ip', '192.168.1.100') ]
			: document.createTextNode(device.ip || '')),
		E('td', { 'class': 'td' }, [ routingCell(device.mac) ]),
		E('td', { 'class': 'td' }, [
			device.connected ? statusPill(true, _('в сети'), '') : statusPill(false, '', _('не в сети')),
			guarded && !state.appliedMacs.has(device.mac)
				? statusPill(false, '', _('kill switch после применения'))
				: killSwitch ? statusPill(true, _(' kill switch'), '') : '',
			device.wireless && device.network ? E('small', {}, document.createTextNode(' Wi-Fi: ' + device.network)) : '',
			guarded && device.foreign_lease ? E('div', {}, FOREIGN_LEASE_NOTE) : '',
			unavailable ? E('div', { 'class': 'error' }, document.createTextNode(reason)) : ''
		])
	]);
}

// Кто ссылается на набор, словами: отказ «используется» без имён отправляет
// пользователя искать вслепую.
function rulesetReferrers(tag) {
	const found = [];
	state.rules.forEach(function(rule, index) {
		if ((rule.rule_sets || []).some(ref => ref.split(':')[0] === tag))
			found.push(_('правило %d').format(index + 1));
	});
	return found;
}

// Who points at this connection, in words. A refusal that only says "in use"
// leaves the user hunting for the reference.
function referrers(tag) {
	const found = [];
	state.rules.forEach(function(rule, index) {
		if (rule.target === tag)
			found.push(_('правило %d').format(index + 1));
	});
	if (state.final === tag)
		found.push(_('остальной трафик'));
	return found;
}

// The link holds the uuid and the Reality key, and it is shown as it is — the
// router no longer masks it, because whoever can open this page is an admin who
// could read the same values straight out of uci. What is left to protect is the
// screen itself, so the link stays folded away until asked for: a shoulder or a
// screenshot catches the row, not the secret.
const HIDDEN_LINK = 'vless://••••••••••••';

function linkCell(outbound) {
	const text = E('code', {
		'data-field': 'link', 'style': 'word-break:break-all'
	}, HIDDEN_LINK);
	let shown = false;
	// Not ui.createHandlerFn: nothing is awaited, and the row must not be
	// rebuilt underneath the button that was just clicked.
	const toggle = E('button', {
		'class': 'btn cbi-button-neutral',
		'data-action': 'reveal-link',
		'style': 'margin-left:.5em',
		'click': function(ev) {
			shown = !shown;
			text.textContent = shown ? outbound.link : HIDDEN_LINK;
			dom.content(ev.currentTarget, shown ? _('Скрыть') : _('Показать'));
		}
	}, _('Показать'));
	return E('td', { 'class': 'td' }, [ text, toggle ]);
}

function outboundRow(outbound, owner) {
	const used = referrers(outbound.tag);
	return E('tr', { 'class': 'tr', 'data-tag': outbound.tag }, [
		E('td', { 'class': 'td' }, document.createTextNode(outbound.tag)),
		E('td', { 'class': 'td' }, document.createTextNode(outbound.label || '—')),
		linkCell(outbound),
		E('td', { 'class': 'td' }, [
			// Usable in a rule already, but only on this page until an apply
			// puts it on the router.
			outbound.pending ? statusPill(false, '', _('не сохранено')) : '',
			used.length
				? statusPill(true, _('используется'), '')
				: statusPill(false, '', _('не используется'))
		]),
		E('td', { 'class': 'td' }, [
			E('button', {
				'class': 'btn cbi-button-negative',
				'data-action': 'remove-outbound',
				'disabled': used.length ? '' : null,
				'title': used.length
					? _('Ссылаются: %s').format(used.join(', '))
					: _('Удалить подключение'),
				'click': ui.createHandlerFn(owner, function() {
					state.outbounds = state.outbounds.filter(function(other) {
						return other.tag !== outbound.tag;
					});
					refresh();
				})
			}, _('Удалить'))
		])
	]);
}

// Deleting a rule is the only way to release a device: rules have no switch,
// precisely so that editing one cannot open a path out by accident. Say what it
// costs before doing it.
function confirmRuleRemoval(index, owner) {
	const rule = state.rules[index];
	const losing = (rule.clients || []).filter(function(mac) {
		return !state.rules.some(function(other, position) {
			return position !== index && (other.clients || []).indexOf(mac) >= 0;
		});
	});

	ui.showModal(_('Удалить правило?'), [
		E('p', {}, losing.length
			? document.createTextNode(_('Устройства получат прямой выход в интернет и лишатся закреплённого адреса: %s.')
				.format(losing.map(deviceLabel).join(', ')))
			: _('Эти устройства названы и другими правилами, поэтому останутся под kill switch.')),
		E('div', { 'class': 'right', 'style': ACTION_ROW }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Отмена')),
			E('button', {
				'class': 'btn cbi-button-negative important',
				'click': ui.createHandlerFn(owner, function() {
					state.rules.splice(index, 1);
					ui.hideModal();
					refresh();
				})
			}, _('Удалить'))
		])
	]);
}

const MAC_PATTERN = /^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$/;

function normalizeMac(value) {
	const mac = String(value || '').trim().toUpperCase();
	return MAC_PATTERN.test(mac) ? mac : null;
}

// A private MAC changes on every association, so a lease cannot pin it and the
// backend refuses it outright. Better said here than after an apply.
function isPrivateMac(mac) {
	return /^[0-9A-F][2367ABEF]:/.test(mac || '');
}

function deviceLabel(mac) {
	const known = state.devices.filter(function(device) { return device.mac === mac; })[0];
	return known && known.name ? '%s (%s)'.format(known.name, mac) : mac;
}

// Picks the devices for one rule. Opened per rule rather than driven from the
// device table: a device belongs to a rule, and several rules may name it.
//
// The name is editable here, on the row being ticked: naming a device is part of
// picking it, and a device discovered without a lease has no name to show until
// somebody gives it one. It edits the same device record the table does, so the
// fact still lives in one place — unlike the address, which stays in the table,
// because it is the lease itself and two rules must not each move it.
function devicePicker(rule, owner, onDone) {
	const chosen = {};
	(rule.clients || []).forEach(function(mac) { chosen[mac] = true; });

	// Devices already named by the rule but never discovered still have to show,
	// or opening the picker would silently drop them.
	const known = {};
	state.devices.forEach(function(device) { known[device.mac] = device; });
	const listed = state.devices.slice();
	Object.keys(chosen).forEach(function(mac) {
		if (!known[mac])
			listed.push({ mac: mac, name: '', ip: '', private_mac: isPrivateMac(mac) });
	});

	const body = E('tbody', {});
	const filter = E('input', {
		'class': 'cbi-input-text', 'style': 'width:100%',
		'placeholder': _('Поиск по имени, MAC или адресу')
	});
	const manual = E('input', { 'class': 'cbi-input-text', 'placeholder': '00:11:22:33:44:55' });
	const manualError = E('div', { 'class': 'error', 'style': 'display:none' });

	function draw() {
		const needle = filter.value.trim().toLowerCase();
		const rows = listed.filter(function(device) {
			if (!needle)
				return true;
			return [device.mac, device.name, device.ip].join(' ').toLowerCase().indexOf(needle) >= 0;
		}).map(function(device) {
			const blocked = device.private_mac;
			// Only a device the rule names carries a lease, and the name is
			// stored in it, so there is nothing to keep a name on until the row
			// is ticked.
			const name = bindField(device, 'name', _('Имя устройства'));
			name.disabled = blocked || !chosen[device.mac];
			name.title = device.foreign_lease ? FOREIGN_LEASE_NOTE : name.disabled && !blocked
				? _('Отметьте устройство, чтобы задать имя') : '';
			const box = E('input', {
				'type': 'checkbox',
				'data-mac': device.mac,
				'checked': chosen[device.mac] ? '' : null,
				'disabled': blocked ? '' : null,
				'title': blocked ? _('Приватный MAC: правило для него создать нельзя') : ''
			});
			box.addEventListener('change', function() {
				if (box.checked)
					chosen[device.mac] = true;
				else
					delete chosen[device.mac];
				name.disabled = !box.checked;
				name.title = device.foreign_lease ? FOREIGN_LEASE_NOTE : box.checked ? '' : _('Отметьте устройство, чтобы задать имя');
			});
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, [ box ]),
				E('td', { 'class': 'td' }, [ name ]),
				E('td', { 'class': 'td' }, document.createTextNode(device.mac)),
				E('td', { 'class': 'td' }, document.createTextNode(device.ip || '—')),
				E('td', { 'class': 'td' }, blocked
					? E('span', { 'class': 'label warning' }, _('приватный MAC'))
					: (device.connected ? _('в сети') : ''))
			]);
		});
		dom.content(body, rows.length ? rows
			: E('tr', {}, E('td', { 'colspan': 5 }, _('Ничего не найдено'))));
	}

	filter.addEventListener('input', draw);
	draw();

	ui.showModal(_('Устройства правила'), [
		E('p', {}, _('Имя задаётся здесь и сохраняется у отмеченных устройств. Адрес не редактируется: аренда у устройства одна, и правится она в таблице устройств.')),
		E('div', { 'class': 'cbi-value' }, [ filter ]),
		E('div', { 'style': 'max-height:20em;overflow:auto' }, [
			E('table', { 'class': 'table', 'id': 'zarap-picker' }, [
				E('thead', {}, E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, ''),
					E('th', { 'class': 'th' }, _('Имя')),
					E('th', { 'class': 'th' }, _('MAC')),
					E('th', { 'class': 'th' }, _('Адрес')),
					E('th', { 'class': 'th' }, _('Состояние'))
				])),
				body
			])
		]),
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Добавить MAC вручную')),
			E('div', { 'class': 'cbi-value-field' }, [
				manual,
				E('button', {
					'class': 'btn cbi-button-neutral',
					'style': 'margin-left:.5em',
					'click': function() {
						const mac = normalizeMac(manual.value);
						if (!mac) {
							manualError.style.display = '';
							dom.content(manualError, _('Некорректный MAC-адрес'));
							return;
						}
						if (isPrivateMac(mac)) {
							manualError.style.display = '';
							dom.content(manualError, _('Приватный MAC: правило для него создать нельзя'));
							return;
						}
						manualError.style.display = 'none';
						manual.value = '';
						chosen[mac] = true;
						if (!listed.some(function(device) { return device.mac === mac; }))
							listed.push({ mac: mac, name: '', ip: '', private_mac: false });
						filter.value = '';
						draw();
					}
				}, _('Добавить')),
				manualError
			])
		]),
		E('div', { 'class': 'right', 'style': ACTION_ROW }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Отмена')),
			E('button', {
				'class': 'btn cbi-button-positive important',
				'click': ui.createHandlerFn(owner, function() {
					rule.clients = Object.keys(chosen);
					// A MAC typed by hand, or one named by a rule but never
					// discovered, has no row in the device table — and that is
					// the only place its address can be entered, without which
					// the apply is refused. Give it one.
					rule.clients.forEach(function(mac) {
						if (state.devices.some(function(device) { return device.mac === mac; }))
							return;
						state.devices.push(listed.filter(function(device) {
							return device.mac === mac;
						})[0] || { mac: mac, name: '', ip: '', private_mac: isPrivateMac(mac) });
					});
					ui.hideModal();
					onDone();
				})
			}, _('Готово'))
		])
	]);
}

// Правило без устройств действует на весь LAN, поэтому блокировка в нём — это
// «этого не будет ни у кого». Стоит сказать до сохранения, а не после звонка
// от домашних.
function confirmBlanketBlock(select, previous, rule, owner) {
	ui.showModal(_('Заблокировать для всех?'), [
		E('p', {}, document.createTextNode(_('Правило не называет устройств, поэтому запрет коснётся всей локальной сети: %s.')
			.format(destinationSummary(rule)))),
		E('div', { 'class': 'right', 'style': ACTION_ROW }, [
			E('button', {
				'class': 'btn',
				'click': ui.createHandlerFn(owner, function() {
					rule.target = previous;
					select.value = previous;
					ui.hideModal();
					refresh();
				})
			}, _('Отмена')),
			E('button', {
				'class': 'btn cbi-button-negative important',
				'click': ui.createHandlerFn(owner, function() {
					ui.hideModal();
					refresh();
				})
			}, _('Заблокировать'))
		])
	]);
}

function targetSelect(current, onChange) {
	const select = E('select', { 'class': 'cbi-input-select' });
	const options = [ { value: 'direct', text: _('напрямую') } ]
		.concat(state.outbounds.map(function(outbound) {
			return { value: outbound.tag, text: outbound.label || outbound.tag };
		}))
		.concat([ { value: 'block', text: _('заблокировать') } ]);
	options.forEach(function(option) {
		select.appendChild(E('option', { 'value': option.value }, document.createTextNode(option.text)));
	});
	// Set through the property rather than a selected attribute: the value is
	// what the change handler reads back, and this needs no help from however
	// attributes happen to be applied.
	select.value = current;
	select.addEventListener('change', function() { onChange(select.value); });
	return select;
}

function moveRule(index, delta) {
	const target = index + delta;
	if (target < 0 || target >= state.rules.length)
		return;
	const moved = state.rules.splice(index, 1)[0];
	state.rules.splice(target, 0, moved);
	refresh();
}

// A rule with no devices but with a destination applies to the whole LAN, which
// is a different thing from a rule nobody has finished writing yet. Saying
// "устройства не выбраны" for both would hide the first behind the second.
function sourceSummary(rule) {
	if ((rule.clients || []).length)
		return (rule.clients || []).map(deviceLabel).join(', ');
	return isConditional(rule) ? _('любое устройство') : _('устройства не выбраны');
}

// The conditions by destination, in words. They cannot be edited on this page
// yet — they arrive from /etc/config/zarap — but a rule that quietly looks like
// it covers everything a device does would be a lie about what is applied.
function destinationSummary(rule) {
	const parts = [];
	if ((rule.domains || []).length)
		parts.push((rule.domains || []).join(', '));
	if ((rule.rule_sets || []).length)
		parts.push((rule.rule_sets || []).map(rulesetLabel).join(', '));
	if ((rule.ip_cidr || []).length)
		parts.push((rule.ip_cidr || []).join(', '));
	if ((rule.ports || []).length)
		parts.push(_('порт %s').format((rule.ports || []).join(', ')));
	if (rule.network)
		parts.push(rule.network);
	return parts.length ? parts.join(' · ') : _('любой адрес');
}

// Тег вроде rs_1 в конфиге xray узнаваем, а в таблице правил — нет.
function rulesetLabel(ref) {
	const separator = ref.indexOf(':');
	if (separator < 0)
		return ref;
	const tag = ref.slice(0, separator);
	const category = ref.slice(separator + 1);
	const known = state.rulesets.filter(function(ruleset) {
		return ruleset.tag === tag;
	})[0];
	return known && category ? (known.label || tag) + ' [' + category + ']' : ref;
}

// Проверки ввода повторяют те, что стоят на роутере: круг запроса ради опечатки
// в домене никому не нужен, а формулировка отказа должна быть той же, иначе
// пользователь решит, что это две разные ошибки.
function checkDomain(value) {
	const text = value.trim().toLowerCase();
	if (text.indexOf('://') >= 0 || text.indexOf('/') >= 0)
		return _('Домен пишется без схемы и пути: %s').format(text);
	if (text.indexOf('*') >= 0)
		return _('Звёздочка не нужна: %s — запись и так покрывает поддомены. Для одних поддоменов начните с точки').format(text);
	if (!/^[!-~]+$/.test(text))
		return _('Домен %s записан не ASCII: укажите его в punycode (xn--…)').format(text);
	if (!/^\.?[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+$/.test(text))
		return _('Некорректный домен: %s').format(text);
	return '';
}

function checkRange(value) {
	const text = value.trim();
	if (text.indexOf(':') >= 0)
		return _('IPv6-диапазон %s не поддерживается: IPv6 не маршрутизируется и в LAN не раздаётся').format(text);
	const parts = text.split('/');
	if (!isIpv4(parts[0]) || parts.length > 2)
		return _('Некорректный диапазон адресов: %s').format(text);
	if (parts.length === 2 && (!/^\d{1,2}$/.test(parts[1]) || Number(parts[1]) > 32))
		return _('Некорректная маска в диапазоне: %s').format(text);
	return '';
}

function checkPort(value) {
	const text = value.trim();
	const bounds = text.split(':');
	if (bounds.length > 2)
		return _('Некорректный порт: %s').format(text);
	for (let index = 0; index < bounds.length; index++)
		if (!/^\d{1,5}$/.test(bounds[index]) || Number(bounds[index]) < 1 || Number(bounds[index]) > 65535)
			return _('Порт должен быть от 1 до 65535: %s').format(text);
	if (bounds.length === 2 && Number(bounds[0]) > Number(bounds[1]))
		return _('В диапазоне портов начало больше конца: %s').format(text);
	return '';
}

// Многострочное поле: запись на строку. Возвращает список и первую ошибку —
// пустые строки просто выбрасываются, чтобы лишний перевод строки не считался
// пустой записью.
function readEntries(area, check) {
	const values = [], seen = {};
	let error = '';
	area.value.split('\n').forEach(function(line) {
		const text = line.trim();
		if (!text)
			return;
		const complaint = check(text);
		if (complaint && !error)
			error = complaint;
		const normalized = text.toLowerCase();
		if (seen[normalized]) {
			if (!error)
				error = _('Запись %s указана в правиле дважды').format(text);
			return;
		}
		seen[normalized] = true;
		values.push(normalized);
	});
	return { values: values, error: error };
}

function conditionField(label, hint, value) {
	const area = E('textarea', {
		'class': 'cbi-input-textarea', 'rows': 4, 'style': 'width:100%',
		'data-field': label
	});
	area.value = (value || []).join('\n');
	return {
		area: area,
		node: E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, label),
			E('div', { 'class': 'cbi-value-field' }, [
				area, E('div', {}, E('small', {}, hint))
			])
		])
	};
}

// Условия по назначению одного правила. Домены, адреса и порты — по записи на
// строку; наборы правил отмечаются, потому что они уже объявлены отдельно.
async function inspectRuleset(source) {
	const result = await L.resolveDefault(callInspectRuleset(source.url, source.kind,
		state.rulesetDetour === 'direct' ? [] : submittedOutbounds(),
		state.rulesetDetour, bootstrapValue()), null);
	if (!result || !result.ok) {
		notify(result);
		return false;
	}
	state.catalog.set(source.url, result);
	return true;
}

function categoryPicker(source, chosen) {
	const prefix = source.tag + ':';
	const panel = E('div', { 'style': 'margin:.5em 0 1em', 'data-source': source.tag });
	const chips = E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:.3em;margin:.4em 0' });
	const body = E('div');
	const search = E('input', { 'type': 'search', 'class': 'cbi-input-text',
		'aria-label': _('Поиск категорий в %s').format(source.label || source.tag),
		'placeholder': _('Поиск по категориям'), 'style': 'width:100%' });
	const matches = E('div', { 'style': 'max-height:12em;overflow:auto;margin-top:.3em' });
	let limit = 40;
	function drawChips(categories) {
		const selected = Array.from(chosen).filter(ref => ref.startsWith(prefix));
		dom.content(chips, selected.map(function(ref) {
			const name = ref.slice(prefix.length);
			const missing = categories && !categories.includes(name) &&
				!(source.kind === 'geosite' && categories.includes(name.split('@')[0]));
			return E('button', { 'type': 'button', 'class': 'btn' + (missing ? ' cbi-button-negative' : ''),
				'aria-label': _('Убрать %s').format(name), 'title': missing ? _('Нет в файле') : name,
				'click': function() {
					chosen.delete(ref);
					for (const box of matches.querySelectorAll('input'))
						if (box.value === name)
							box.checked = false;
					drawChips(categories);
				}
			}, document.createTextNode(name + (missing ? _(' (нет в файле)') : '') + ' ×'));
		}));
	}

	function draw() {
		const info = state.catalog.get(source.url);
		const categories = info && info.categories;
		drawChips(categories);
		if (!categories) {
			dom.content(body, E('button', { 'type': 'button', 'class': 'btn',
				'click': async function(ev) {
					const button = ev.currentTarget;
					button.disabled = true;
					dom.content(button, _('Загрузка…'));
					await inspectRuleset(source);
					draw();
					dom.content(document.querySelector('#zarap-rulesets-body'), renderRulesets());
				}
			}, _('Загрузить категории')));
			return;
		}
		if (!body.contains(search))
			dom.content(body, [ search, matches ]);
		const query = search.value.trim().toLowerCase();
		const names = categories.filter(name => name.includes(query));
		const rows = names.slice(0, limit).map(function(name) {
			const ref = prefix + name;
			const box = E('input', { 'type': 'checkbox', 'data-ruleset': source.tag,
				'value': name, 'checked': chosen.has(ref) ? '' : null });
			box.addEventListener('change', function() {
				if (box.checked)
					chosen.add(ref);
				else
					chosen.delete(ref);
				drawChips(categories);
			});
			return E('label', { 'style': 'display:block;padding:.2em 0' }, [ box, ' ' + name ]);
		});
		if (names.length > limit)
			rows.push(E('button', { 'type': 'button', 'class': 'btn',
				'click': function() { limit += 40; draw(); }
			}, _('Показать ещё (%d)').format(names.length - limit)));
		dom.content(matches, rows.length ? rows : [ E('em', {}, _('Категории не найдены')) ]);
	}
	search.addEventListener('input', function() {
		limit = 40;
		matches.scrollTop = 0;
		draw();
	});
	dom.content(panel, [ E('strong', {}, document.createTextNode(source.label || source.tag)),
		E('small', {}, document.createTextNode(' · ' + source.kind)), chips, body ]);
	draw();
	return panel;
}

function destinationPicker(rule, owner, onDone) {
	const domains = conditionField(_('Домены'),
		_('youtube.com — имя и всё под ним, .googlevideo.com — только поддомены'),
		rule.domains);
	const ranges = conditionField(_('Диапазоны адресов'),
		_('149.154.160.0/20 или один адрес; только IPv4'), rule.ip_cidr);
	const ports = conditionField(_('Порты'),
		_('443 или диапазон 1000:2000'), rule.ports);

	const network = E('select', { 'class': 'cbi-input-select', 'data-field': 'network' });
	[ { value: '', text: _('любой') }, { value: 'tcp', text: 'tcp' },
	  { value: 'udp', text: 'udp' } ].forEach(function(option) {
		network.appendChild(E('option', { 'value': option.value }, document.createTextNode(option.text)));
	});
	network.value = rule.network || '';

	const chosen = new Set(rule.rule_sets || []);
	const sets = state.rulesets.map(source => categoryPicker(source, chosen));
	for (const ref of chosen) {
		if (!state.rulesets.some(source => ref.startsWith(source.tag + ':')))
			sets.push(E('button', { 'class': 'btn cbi-button-negative', 'type': 'button',
				'click': function(ev) { chosen.delete(ref); ev.currentTarget.remove(); }
			}, document.createTextNode(_('Неизвестный список %s ×').format(ref))));
	}

	const error = E('div', { 'class': 'error', 'style': 'display:none' });

	ui.showModal(_('Куда идёт трафик'), [
		E('p', {}, _('Домены, адреса и списки соединяются через «или»: подходит любое из перечисленного. Порт и протокол уточняют всё правило целиком.')),
		E('p', {}, E('small', {}, _('Правило по домену действует на соединения, где имя видно в запросе, и не спасает, если домен блокируется в DNS: наружу уходит адрес, который клиент получил от DNS.'))),
		domains.node,
		ranges.node,
		ports.node,
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Протокол')),
			E('div', { 'class': 'cbi-value-field' }, [ network ])
		]),
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Списки правил')),
			E('div', { 'class': 'cbi-value-field' }, sets.length ? sets
				: [ E('em', {}, _('Списков пока нет: добавьте их в секции «Списки правил»')) ])
		]),
		error,
		E('div', { 'class': 'right', 'style': ACTION_ROW }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Отмена')),
			E('button', {
				'class': 'btn cbi-button-positive important',
				'data-action': 'save-destination',
				'click': ui.createHandlerFn(owner, function() {
					const read = [ readEntries(domains.area, checkDomain),
						readEntries(ranges.area, checkRange),
						readEntries(ports.area, checkPort) ];
					const complaint = read.filter(function(part) { return part.error; })[0];
					if (complaint) {
						error.style.display = '';
						dom.content(error, document.createTextNode(complaint.error));
						return;
					}
					rule.domains = read[0].values;
					rule.ip_cidr = read[1].values;
					rule.ports = read[2].values;
					rule.network = network.value;
					rule.rule_sets = Array.from(chosen);
					ui.hideModal();
					onDone();
				})
			}, _('Готово'))
		])
	]);
}

function ruleRow(rule, index, owner) {
	return E('tr', { 'class': 'tr', 'data-rule': String(index) }, [
		E('td', { 'class': 'td' }, String(index + 1)),
		E('td', { 'class': 'td' }, [
			E('span', { 'data-field': 'clients' }, document.createTextNode(sourceSummary(rule))),
			E('button', {
				'class': 'btn cbi-button-neutral',
				'style': 'margin-left:.5em',
				'click': ui.createHandlerFn(owner, function() {
					devicePicker(rule, owner, refresh);
				})
			}, _('Устройства…'))
		]),
		E('td', { 'class': 'td' }, [
			E('span', { 'data-field': 'destination' }, document.createTextNode(destinationSummary(rule))),
			E('button', {
				'class': 'btn cbi-button-neutral',
				'style': 'margin-left:.5em',
				'click': ui.createHandlerFn(owner, function() {
					destinationPicker(rule, owner, refresh);
				})
			}, _('Куда…'))
		]),
		E('td', { 'class': 'td' }, [
			(function() {
				const previous = rule.target;
				const select = targetSelect(rule.target, function(value) {
					rule.target = value;
					if (value === 'block' && !(rule.clients || []).length)
						confirmBlanketBlock(select, previous, rule, owner);
					else
						refresh();
				});
				return select;
			})()
		]),
		E('td', { 'class': 'td' }, [
			E('button', {
				'class': 'btn cbi-button-neutral',
				'title': _('Выше'),
				'disabled': index === 0 ? '' : null,
				'click': ui.createHandlerFn(owner, function() { moveRule(index, -1); })
			}, '↑'),
			E('button', {
				'class': 'btn cbi-button-neutral',
				'title': _('Ниже'),
				'disabled': index === state.rules.length - 1 ? '' : null,
				'click': ui.createHandlerFn(owner, function() { moveRule(index, 1); })
			}, '↓'),
			E('button', {
				'class': 'btn cbi-button-negative',
				'style': 'margin-left:.5em',
				'click': ui.createHandlerFn(owner, function() { confirmRuleRemoval(index, owner); })
			}, _('Удалить'))
		])
	]);
}

const DAT_PRESETS = [
	{ label: 'V2Fly GeoSite', kind: 'geosite', url: 'https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat' },
	{ label: 'Xray GeoIP Lite', kind: 'geoip', url: 'https://github.com/XTLS/Xray-rules-dat/releases/latest/download/geoip-lite.dat' }
];

async function addSource(source) {
	if (state.rulesets.some(item => item.url === source.url)) {
		ui.addNotification(null, E('p', {}, _('Этот источник уже добавлен. Выберите категории в правиле.')), 'error');
		return false;
	}
	const tag = allocateRulesetTag();
	if (!tag) {
		ui.addNotification(null, E('p', {}, _('Слишком много списков')), 'error');
		return false;
	}
	const buttons = document.querySelectorAll('#zarap-add-ruleset, [data-preset]');
	buttons.forEach(button => { button.disabled = true; });
	const progress = document.querySelector('#zarap-inspecting');
	dom.content(progress, _('Загружаю файл и читаю категории…'));
	try {
		if (!await inspectRuleset(source))
			return false;
		state.rulesets.push(Object.assign({ tag: tag }, source));
		refresh();
		return true;
	}
	finally {
		buttons.forEach(button => { button.disabled = false; });
		dom.content(progress, '');
	}
}

function validSourceUrl(url) {
	return /^https:\/\/[!-~]+$/.test(url) && !/[<>"'\\]/.test(url);
}

function rulesetRow(ruleset, owner) {
	const used = rulesetReferrers(ruleset.tag);
	const info = state.catalog.get(ruleset.url);
	const spec = ruleset.kind + (info ? ' · ' + formatBytes(info.size) + ' · ' +
		_('категорий: %d').format(info.count || (info.categories ? info.categories.length : 0)) : ' · ' + _('не загружен'));
	const tight = info && state.cache.free && info.size + CACHE_WARNING > state.cache.free;
	return E('tr', { 'class': 'tr', 'data-ruleset': ruleset.tag }, [
		E('td', { 'class': 'td' }, document.createTextNode(ruleset.label || ruleset.tag)),
		E('td', { 'class': 'td' }, [ E('span', {}, document.createTextNode(spec)),
			tight ? E('div', { 'class': 'error' }, _('Для хранения и обновления файла может не хватить места')) : '' ]),
		E('td', { 'class': 'td' }, E('code', { 'style': 'word-break:break-all' }, document.createTextNode(ruleset.url))),
		E('td', { 'class': 'td' }, used.length
			? statusPill(true, _('используется'), '')
			: statusPill(false, '', _('не используется'))),
		E('td', { 'class': 'td' }, [
			E('button', {
				'class': 'btn cbi-button-negative',
				'data-action': 'remove-ruleset',
				'disabled': used.length ? '' : null,
				'title': used.length
					? _('Ссылаются: %s').format(used.join(', '))
					: _('Удалить список'),
				'click': ui.createHandlerFn(owner, function() {
					state.catalog.delete(ruleset.url);
					state.rulesets = state.rulesets.filter(function(other) {
						return other.tag !== ruleset.tag;
					});
					refresh();
				})
			}, _('Удалить'))
		])
	]);
}

function renderRulesets(owner) {
	if (owner)
		renderRulesets.owner = owner;
	const context = renderRulesets.owner;
	return state.rulesets.length
		? state.rulesets.map(function(ruleset) { return rulesetRow(ruleset, context); })
		: E('tr', {}, E('td', { 'colspan': 5 }, _('Списков пока нет')));
}

// Одна строка на все списки: подключение и расписание автообновления у блока
// geodata в xray-core общие на все .dat-файлы.
function rulesetDetourRow() {
	// Подключение могли удалить, а выбор остался на него ссылаться: тогда ни
	// один список не обновится, и молчать об этом нельзя. Оставшийся выбор
	// показывается как есть — подменить его на direct значило бы тихо увести
	// загрузку туда, где источник и заблокирован.
	const missing = state.rulesetDetour !== 'direct' && !state.outbounds.some(function(outbound) {
		return outbound.tag === state.rulesetDetour;
	});
	const options = [ E('option', { 'value': 'direct' }, _('напрямую')) ]
		.concat(state.outbounds.map(function(outbound) {
			return E('option', { 'value': outbound.tag }, document.createTextNode(outbound.label || outbound.tag));
		}));
	if (missing)
		options.push(E('option', { 'value': state.rulesetDetour }, document.createTextNode(state.rulesetDetour)));
	const select = E('select', {
		'id': 'zarap-ruleset-detour', 'class': 'cbi-input-select'
	}, options);
	// Через свойство, а не через атрибут selected: значение читает обработчик
	// change, и ему не должно быть дела до того, как применились атрибуты.
	select.value = state.rulesetDetour;
	select.addEventListener('change', function() {
		state.rulesetDetour = select.value;
		refresh();
	});

	const intervalPresets = [
		[ '1d', _('раз в день') ],
		[ '12h', _('дважды в день') ],
		[ '168h', _('раз в неделю') ],
		[ '', _('не обновлять') ]
	];
	const intervalOptions = intervalPresets.map(function(pair) {
		return E('option', { 'value': pair[0] }, pair[1]);
	});
	if (!intervalPresets.some(function(pair) { return pair[0] === state.rulesetInterval; }))
		intervalOptions.push(E('option', { 'value': state.rulesetInterval }, document.createTextNode(state.rulesetInterval)));
	const intervalSelect = E('select', {
		'id': 'zarap-ruleset-interval', 'class': 'cbi-input-select'
	}, intervalOptions);
	intervalSelect.value = state.rulesetInterval;
	intervalSelect.addEventListener('change', function() {
		state.rulesetInterval = intervalSelect.value;
		refresh();
	});

	return E('span', { 'style': 'display:inline-flex;flex-wrap:wrap;gap:.5em 1.25em;align-items:center' }, [
		E('span', {}, [ _('Скачивать списки через: '), select ]),
		E('span', {}, [ _('Обновлять списки: '), intervalSelect ]),
		missing ? E('div', { 'class': 'error', 'data-field': 'ruleset-detour-missing', 'style': 'flex-basis:100%' },
			_('подключение удалено — списки не обновятся')) : ''
	]);
}

// Строка про место: суммарный размер .dat-файлов в /etc/zarap/assets и остаток
// на разделе /overlay.
function renderCache() {
	const cache = state.cache || { size: 0, free: 0 };
	const tight = cache.free && cache.free < CACHE_WARNING;
	return E('span', {}, [
		E('span', {}, _('Кэш списков: %s, свободно на /overlay: %s')
			.format(formatBytes(cache.size), formatBytes(cache.free))),
		tight ? E('div', { 'class': 'error', 'data-field': 'cache-warning' },
			_('Места мало: .dat-файлы списков могут не поместиться на /overlay.')) : ''
	]);
}

// «Обновить сейчас». По расписанию .dat-файлы обновляет xray-core через блок
// geodata с горячей перезагрузкой; кнопка принудительно перекачивает их прямо
// сейчас с откатом на прежние файлы при ошибке.
function rulesetRefreshRow(owner) {
	if (owner)
		rulesetRefreshRow.owner = owner;
	const context = rulesetRefreshRow.owner;
	// Роутер обновит то, что ему применили, поэтому и кнопка смотрит на
	// применённое: набранный, но не сохранённый список xray ещё не видел.
	const applied = state.hasAppliedSources;
	const pending = rulesetSnapshot() !== state.appliedRulesets;
	const note = !applied
		? _('Обновление доступно после применения правила со списком.')
		: state.enabled
		? _('Файлы .dat скачиваются заново и проверяются перед перезапуском xray. При ошибке прежние файлы возвращаются на место.')
		: _('Zarap выключен: файлы .dat скачаются заново и сохранятся на роутере без запуска xray.');
	return E('span', {}, [
		E('button', {
			'id': 'zarap-refresh-rulesets',
			'class': 'btn cbi-button-action',
			'disabled': applied ? null : '',
			'title': applied ? '' : _('Списки ещё не используются в применённых правилах'),
			'click': ui.createHandlerFn(context, async function(ev) {
				const button = ev.currentTarget;
				button.disabled = true;
				dom.content(button, _('Обновление…'));
				const result = await callRefreshRulesets();
				if (result && result.ok) {
					state.cache = result.cache || state.cache;
					const status = await L.resolveDefault(callStatus([]), {});
					const warning = document.querySelector('#zarap-geodata-warning');
					if (warning && !status.geodata_rollback)
						warning.remove();
					for (const source of (status.rulesets || []))
						if (source.size && state.rulesets.some(item => item.url === source.url && item.kind === source.kind))
							state.catalog.set(source.url, source);
				}
				notify(result, result && result.restarted
					? _('Списки скачаны заново и применены в xray')
					: _('Файлы списков (.dat) обновлены на роутере'));
				// Перерисовка возвращает кнопку в исходное состояние и заодно
				// показывает новый размер кэша.
				refresh();
			})
		}, _('Обновить списки сейчас')),
		E('small', { 'style': 'margin-left:.5em' }, document.createTextNode(note)),
		pending ? E('div', { 'data-field': 'ruleset-refresh-pending' },
			E('small', {}, applied
				? _('Есть несохранённые изменения источников или категорий — обновится то, что уже применено')
				: _('Сохраните изменения источников и категорий.'))) : ''
	]);
}

// Доменное правило меняет путь, но не точку назначения: наружу уходит адрес,
// который клиент получил от DNS. Пока имя не резолвится через прокси, такое
// правило обходит DPI по SNI и не обходит блокировку, устроенную в DNS.
function renderDnsNote() {
	const forwarded = (state.dns || {}).forwarded || 0;
	return E('small', {}, forwarded
		? _('Через прокси резолвится имён: %d — их адреса Zarap получает сам, минуя DNS провайдера. Остальные домены в правилах защищены только от DPI по имени.').format(forwarded)
		: _('Правило по домену действует на соединения, где имя видно в запросе. Оно не спасает, если домен блокируется в DNS: наружу уходит адрес, который клиент получил от провайдера. Резолв через прокси включается сам, когда домен отправлен в подключение.'));
}

// The three sections that change while the page is open. Each renders straight
// from the state, so a redraw after an edit needs no other bookkeeping.
function renderOutbounds(owner) {
	if (owner)
		renderOutbounds.owner = owner;
	const context = renderOutbounds.owner;
	return state.outbounds.length
		? state.outbounds.map(function(outbound) { return outboundRow(outbound, context); })
		: E('tr', {}, E('td', { 'colspan': 5 }, _('Подключений пока нет')));
}

// Switching the remainder to block leaves the whole network without internet
// except for what the rules allow. Legitimate as a whitelist, but not something
// to land on by picking an entry from a list.
function confirmFinal(select, previous, owner) {
	ui.showModal(_('Заблокировать остальной трафик?'), [
		E('p', {}, _('Без интернета останется весь дом, кроме устройств, перечисленных в правилах.')),
		E('div', { 'class': 'right', 'style': ACTION_ROW }, [
			E('button', {
				'class': 'btn',
				'click': ui.createHandlerFn(owner, function() {
					select.value = previous;
					state.final = previous;
					ui.hideModal();
					refresh();
				})
			}, _('Отмена')),
			E('button', {
				'class': 'btn cbi-button-negative important',
				'click': ui.createHandlerFn(owner, function() {
					ui.hideModal();
					refresh();
				})
			}, _('Заблокировать'))
		])
	]);
}

function finalRow(owner) {
	if (owner)
		finalRow.owner = owner;
	const context = finalRow.owner;
	const previous = state.final;
	const select = targetSelect(state.final, function(value) {
		state.final = value;
		if (value === 'block')
			confirmFinal(select, previous, context);
		else
			refresh();
	});
	return E('span', {}, [
		E('span', {}, _('Остальной трафик: ')),
		select,
		// Moving the remainder to a proxy routes everyone but guards nobody:
		// the kill switch comes from the rules alone.
		state.final !== 'direct' && state.final !== 'block'
			? E('small', { 'style': 'margin-left:.5em' },
				_('kill switch от этого ни у кого не появляется — он берётся только из правил'))
			: ''
	]);
}

// The owner is the view instance ui.createHandlerFn binds handlers to. A redraw
// triggered from a handler has no view in scope, so the one from the first
// render is kept here.
function renderRules(owner) {
	if (owner)
		renderRules.owner = owner;
	const context = renderRules.owner;
	return state.rules.length
		? state.rules.map(function(rule, index) { return ruleRow(rule, index, context); })
		: E('tr', {}, E('td', { 'colspan': 5 }, _('Правил пока нет: весь трафик идёт по умолчанию')));
}

function renderDevices() {
	return state.devices.length
		? state.devices.map(deviceRow)
		: E('tr', {}, E('td', { 'colspan': 5 }, _('Устройства пока не обнаружены')));
}

// Отказ резолвера — единственная поломка, которая выглядит как здоровье:
// соединения устанавливаются, ошибок в журнале нет, а трафик не идёт. Поэтому
// он говорится прямо у того поля, которым чинится, а не только строкой
// состояния наверху страницы.
function bootstrapNote() {
	const unresolved = (state.dns || {}).unresolved || '';
	if (!unresolved)
		return '';
	return E('div', { 'class': 'alert-message warning', 'data-field': 'bootstrap-unresolved' }, [
		E('strong', {}, document.createTextNode(_('Имя сервера подключения не разрешается: ') + unresolved)),
		E('br'),
		_('Резолвер %s не отвечает или отдаёт неверный ответ. Пока имя не разрешается, подключение не поднимается: соединения устанавливаются, а трафик не идёт. Попробуйте local — резолвер самого роутера.').format(state.bootstrapDns)
	]);
}

function dotPreset(label, value) {
	return E('button', {
		'type': 'button', 'class': 'btn cbi-button-neutral',
		'click': function() {
			state.fullTunnelDns = value;
			document.querySelector('#zarap-full-tunnel-dns').value = value;
		}
	}, label);
}

// Значение читается из поля, а не из state: change срабатывает по потере
// фокуса, и набранное, но не покинутое поле иначе уехало бы прежним.
function fullTunnelValue() {
	const field = document.querySelector('#zarap-full-tunnel-dns');
	return (field ? field.value.trim() : state.fullTunnelDns) || DEFAULT_DOT;
}

function tunnelValue() {
	const field = document.querySelector('#zarap-tunnel-dns');
	return field ? field.value.trim() : state.tunnelDns;
}

function resolveAllValue() {
	const box = document.querySelector('#zarap-resolve-all');
	return box ? box.checked : state.resolveAll;
}

function bootstrapValue() {
	const field = document.querySelector('#zarap-bootstrap-dns');
	return field ? field.value.trim() : state.bootstrapDns;
}

// Redraws everything a rule change can affect: which connection counts as used,
// which device carries a lease, and where each device's traffic ends up.
function refresh() {
	fillSuggestedAddresses();
	dom.content(document.querySelector('#zarap-outbounds-body'), renderOutbounds());
	dom.content(document.querySelector('#zarap-rules-body'), renderRules());
	dom.content(document.querySelector('#zarap-rulesets-body'), renderRulesets());
	dom.content(document.querySelector('#zarap-ruleset-detour-row'), rulesetDetourRow());
	dom.content(document.querySelector('#zarap-cache'), renderCache());
	dom.content(document.querySelector('#zarap-ruleset-refresh'), rulesetRefreshRow());
	dom.content(document.querySelector('#zarap-dns-note'), renderDnsNote());
	dom.content(document.querySelector('#zarap-bootstrap-note'), bootstrapNote());
	dom.content(document.querySelector('#zarap-devices-body'), renderDevices());
	dom.content(document.querySelector('#zarap-final'), finalRow(finalRow.owner));
}

// Six sections is too many for one scroll, and the ones you configure have
// nothing to do with the ones you read. Rules and devices stay together: adding
// a device to a rule means giving it an address, and that is edited in the
// device table.
const TABS = [
	{ id: 'setup', title: _('Настройка') },
	{ id: 'maintenance', title: _('Обслуживание') }
];

function selectTab(id) {
	TABS.forEach(function(tab) {
		const pane = document.querySelector('#zarap-tab-' + tab.id);
		const button = document.querySelector('#zarap-tabbtn-' + tab.id);
		if (!pane || !button)
			return;
		const active = tab.id === id;
		pane.style.display = active ? '' : 'none';
		button.className = active ? 'cbi-tab' : 'cbi-tab-disabled';
		button.setAttribute('aria-selected', active ? 'true' : 'false');
	});
}

function tabBar() {
	return E('ul', { 'class': 'cbi-tabmenu' }, TABS.map(function(tab) {
		return E('li', { 'id': 'zarap-tabbtn-' + tab.id, 'class': 'cbi-tab-disabled' }, [
			E('a', {
				'href': '#',
				'click': function(ev) { ev.preventDefault(); selectTab(tab.id); }
			}, tab.title)
		]);
	}));
}

function tabPane(id, sections) {
	return E('div', { 'id': 'zarap-tab-' + id, 'style': 'display:none' }, sections);
}

// File and clipboard carry exactly the same policy. A lease belongs to the
// receiving LAN. Its address, as well as runtime and catalog data, stays local.
const TRANSFER_LIMIT = 1024 * 1024;

function exportPolicy() {
	if (!linkAdded())
		return null;
	const config = {
		outbounds: submittedOutbounds(), rules: state.rules, rulesets: state.rulesets,
		ruleset_detour: state.rulesetDetour, ruleset_interval: state.rulesetInterval,
		bootstrap_dns: bootstrapValue(), resolve_all: resolveAllValue(), tunnel_dns: tunnelValue(),
		full_tunnel_dns: fullTunnelValue(),
		final: state.final, clients: leasedClients().map(client => ({ mac: client.mac, name: client.name }))
	};
	const text = JSON.stringify({ format: 'zarap', version: 1, config: config }, null, 2);
	// Never offer a file our own importer would reject (e.g. an empty draft rule).
	try {
		parseTransfer(text);
		return text;
	}
	catch (error) {
		ui.addNotification(null, E('p', {}, document.createTextNode(_('Экспорт невозможен. Проверьте конфигурацию. ') + error.message)), 'error');
		return null;
	}
}

// A missing clients field must never turn a restricted rule into a LAN-wide
// one. Check the whole document and its references before touching the editor.
// Detailed VLESS, DNS, DHCP and Xray checks still belong to validate/apply.
function parseTransfer(text) {
	if (new Blob([text]).size > TRANSFER_LIMIT)
		throw new Error(_('Максимальный размер файла — 1 МиБ.'));
	let doc;
	try {
		doc = JSON.parse(text.trim());
	}
	catch (error) {
		throw new Error(_('Не удалось прочитать JSON. Проверьте файл или вставленный текст.'));
	}
	if (!doc || doc.format !== 'zarap' || doc.version !== 1)
		throw new Error(_('Нужен экспорт Zarap версии 1.'));

	function check(valid, message) {
		if (!valid)
			throw new Error(message || _('Неверная структура настроек Zarap.'));
	}
	function fields(item, names) {
		const keys = names.split(' ');
		check(item && typeof item === 'object' && !Array.isArray(item) &&
			Object.keys(item).length === keys.length && keys.every(key => Object.hasOwn(item, key)));
	}
	// Labels and names are displayed as text nodes, including literal '<'.
	function plainText(value) {
		return typeof value === 'string' && !/[\x00-\x1f\x7f]/.test(value);
	}
	function string(value) {
		return plainText(value) && !value.includes('<');
	}
	function unique(values, normalize) {
		return new Set(values.map(normalize)).size === values.length;
	}

	const config = doc.config;
	// Exports created before full-tunnel DoT have no separate resolver.
	if (config && typeof config === 'object' && !Array.isArray(config) && !Object.hasOwn(config, 'full_tunnel_dns'))
		config.full_tunnel_dns = DEFAULT_DOT;
	fields(config, 'outbounds rules rulesets ruleset_detour ruleset_interval bootstrap_dns resolve_all tunnel_dns full_tunnel_dns final clients');
	check(string(config.full_tunnel_dns));
	check([config.outbounds, config.rules, config.rulesets, config.clients].every(Array.isArray));
	check(typeof config.resolve_all === 'boolean' && string(config.bootstrap_dns) && string(config.tunnel_dns));
	check(string(config.ruleset_interval) && /^(?:[0-9]{1,4}[hd])?$/.test(config.ruleset_interval));

	const targets = new Set(['direct', 'block']), sources = new Set(), urls = new Set();
	for (const out of config.outbounds) {
		fields(out, 'tag label link');
		check(string(out.tag) && /^out_\d+$/.test(out.tag) && !targets.has(out.tag) &&
			plainText(out.label) && plainText(out.link) && out.link.startsWith('vless://') &&
			!out.link.split('#', 1)[0].includes('<'), _('Проверьте подключения в экспорте.'));
		targets.add(out.tag);
	}
	check(targets.has(config.final) && targets.has(config.ruleset_detour) && config.ruleset_detour !== 'block',
		_('Неизвестная цель маршрутизации или загрузки списков.'));
	for (const source of config.rulesets) {
		fields(source, 'tag label url kind');
		check(string(source.tag) && /^rs_\d+$/.test(source.tag) && !sources.has(source.tag) &&
			plainText(source.label) && ['geosite', 'geoip'].includes(source.kind) && string(source.url) &&
			validSourceUrl(source.url) && !urls.has(source.url), _('Проверьте источники списков в экспорте.'));
		sources.add(source.tag);
		urls.add(source.url);
	}

	const devices = new Set(), used = new Set();
	for (const client of config.clients) {
		fields(client, 'mac name');
		const mac = string(client.mac) && normalizeMac(client.mac);
		check(mac && !isPrivateMac(mac) && !devices.has(mac),
			_('Проверьте MAC устройств. Приватные и повторяющиеся MAC недопустимы.'));
		check(plainText(client.name), _('Проверьте имя устройства %s.').format(mac));
		client.mac = mac;
		devices.add(mac);
	}
	for (const [index, rule] of config.rules.entries()) {
		const message = _('Проверьте условия, устройства и цель правила №%s.').format(index + 1);
		fields(rule, 'clients domains rule_sets ip_cidr ports network target');
		check(['clients', 'domains', 'rule_sets', 'ip_cidr', 'ports'].every(key =>
			Array.isArray(rule[key]) && rule[key].every(string)), message);
		rule.clients = rule.clients.map(normalizeMac);
		check(new Set(rule.clients).size === rule.clients.length && rule.clients.every(mac => devices.has(mac)), message);
		rule.clients.forEach(mac => used.add(mac));
		check(targets.has(rule.target) && ['', 'tcp', 'udp'].includes(rule.network) &&
			(rule.clients.length || isConditional(rule)) &&
			rule.domains.every(value => !checkDomain(value)) && rule.ip_cidr.every(value => !checkRange(value)) &&
			rule.ports.every(value => !checkPort(value)) && rule.rule_sets.every(ref =>
				/^rs_\d+:[a-z0-9_!@.-]{1,64}$/.test(ref) && sources.has(ref.split(':')[0])), message);
		// Treat bare IPv4 as /32 and compare numeric ranges like validate_rule_list.
		check(unique(rule.domains, value => value.trim().toLowerCase()) &&
			unique(rule.rule_sets, value => value) &&
			unique(rule.ports, value => value.split(':').map(Number).join(':')) &&
			unique(rule.ip_cidr, value => {
				const [address, mask = '32'] = value.trim().split('/');
				return address + '/' + Number(mask);
			}), _('В правиле №%s повторяется условие.').format(index + 1));
	}
	check(used.size === devices.size, _('Список устройств не совпадает с MAC в правилах.'));
	return config;
}

function previewTransfer(config, local) {
	const clients = new Map(config.clients.map(client => [client.mac, client.name]));
	const devices = new Map(local.devices.map(item => [item.mac, item]));
	const removed = new Set(local.rules.flatMap(rule => rule.clients || []).filter(mac => !clients.has(mac)));
	const rows = [];
	for (const [mac, name] of clients) {
		let item = devices.get(mac);
		if (!item) {
			item = { mac: mac, ip: '', connected: false };
			devices.set(mac, item);
		}
		if (!item.foreign_lease && name)
			item.name = name;
		item.name = clientName(item);
		const address = item.ip || item.suggested_ip;
		rows.push(E('li', {}, [
			document.createTextNode((item.name ? item.name + ' · ' : '') + mac + ' → ' + (address || _('укажите IPv4 вручную'))),
			item.foreign_lease ? _(' (имя и адрес из локальной записи DHCP)') : '',
			!item.ip && address ? _(' (предложен)') : ''
		]));
	}
	const confirm = E('input', { 'type': 'checkbox' });
	const load = E('button', {
		'class': 'btn cbi-button-positive important', 'disabled': removed.size ? '' : null,
		'click': function() {
			if (removed.size && !confirm.checked)
				return;
			loadState(local);
			loadPolicy(config, true);
			state.devices = Array.from(devices.values());
			document.querySelector('#zarap-bootstrap-dns').value = state.bootstrapDns;
			document.querySelector('#zarap-tunnel-dns').value = state.tunnelDns;
			document.querySelector('#zarap-full-tunnel-dns').value = state.fullTunnelDns;
			document.querySelector('#zarap-resolve-all').checked = state.resolveAll;
			for (const id of ['zarap-link', 'zarap-ruleset-url', 'zarap-ruleset-label'])
				document.getElementById(id).value = '';
			ui.hideModal();
			selectTab('setup');
			refresh();
			ui.addNotification(null, E('p', {}, _('Настройки загружены в редактор. Проверьте адреса и переключатель «Включить Zarap», затем нажмите «Сохранить и применить».')), 'info');
			addressesReady();
		}
	}, _('Загрузить в редактор'));
	confirm.addEventListener('change', function() { load.disabled = !confirm.checked; });
	ui.showModal(_('Перенос настроек'), [
		E('p', {}, _('Подключений — %s, правил — %s, списков — %s, устройств с kill switch — %s.')
			.format(config.outbounds.length, config.rules.length, config.rulesets.length, clients.size)),
		E('ul', { 'style': 'max-height:14em;overflow:auto;overflow-wrap:anywhere;padding-left:1em' }, rows),
		E('p', {}, _('Импорт заменит настройки в редакторе, включая несохранённые изменения. Роутер изменит правила только после применения.')),
		!clients.size || document.querySelector('#zarap-enabled').checked ? '' :
			E('p', { 'class': 'alert-message warning' }, _('Zarap выключен. Если оставить его выключенным, после применения kill switch закроет устройствам из правил выход в интернет.')),
		removed.size ? E('div', { 'class': 'alert-message warning' }, [
			E('p', {}, _('После применения эти устройства потеряют kill switch и смогут выйти напрямую в WAN. Zarap удалит созданные им привязки DHCP.')),
			E('ul', { 'style': 'overflow-wrap:anywhere;padding-left:1em' }, Array.from(removed, mac => {
				const item = devices.get(mac);
				const name = item && clientName(item);
				return E('li', {}, document.createTextNode(name ? name + ' · ' + mac : mac));
			})),
			E('label', {}, [confirm, _(' Подтверждаю снятие защиты с этих устройств')])
		]) : '',
		E('div', { 'style': ACTION_ROW }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Отмена')), load
		])
	]);
}

function importDialog() {
	const file = E('input', { 'type': 'file', 'accept': '.json,application/json', 'style': 'max-width:100%' });
	const area = E('textarea', { 'rows': 5, 'style': 'display:block;width:100%;margin-top:1em;box-sizing:border-box', 'spellcheck': 'false',
		'autocomplete': 'off', 'placeholder': _('Вставьте текст настроек Zarap') });
	const error = E('p', { 'class': 'error', 'role': 'alert' });
	// LuCI over HTTP has no Clipboard API. Native paste into the text area
	// works there and when the browser denies clipboard access.
	const paste = navigator.clipboard && navigator.clipboard.readText
		? E('button', { 'class': 'btn', 'click': async function() {
			try {
				area.value = await navigator.clipboard.readText();
				file.value = '';
				error.textContent = '';
			}
			catch (failure) {
				error.textContent = _('Вставьте текст вручную в поле выше.');
				area.focus();
			}
		} }, _('Вставить из буфера')) : '';
	const preview = E('button', {
		'class': 'btn cbi-button-positive important',
		'click': async function() {
			preview.disabled = true;
			error.textContent = '';
			try {
				const selected = file.files[0];
				if (selected && selected.size > TRANSFER_LIMIT)
					throw new Error(_('Максимальный размер файла — 1 МиБ.'));
				const original = area.value;
				const config = parseTransfer(selected ? await selected.text() : original);
				const local = await L.resolveDefault(callStatus(config.clients.map(client => client.mac)), null);
				if (!local || !local.ok || !Array.isArray(local.devices) || !Array.isArray(local.rules))
					throw new Error(_('Не удалось получить устройства и правила роутера. Повторите попытку.'));
				if (preview.isConnected && file.files[0] === selected && (selected || area.value === original))
					previewTransfer(config, local);
			}
			catch (failure) {
				error.textContent = failure.message;
			}
			finally {
				preview.disabled = false;
			}
		}
	}, _('Предпросмотр'));
	file.addEventListener('change', function() { if (file.files.length) area.value = ''; });
	area.addEventListener('input', function() { file.value = ''; });
	ui.showModal(_('Импорт настроек'), [
		E('p', {}, _('Выберите JSON-файл или вставьте текст. Используйте только настройки из доверенного источника.')),
		file, area, error,
		E('div', { 'style': ACTION_ROW }, [
			E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Отмена')), paste, preview
		])
	]);
}

function transferSection() {
	return E('div', { 'class': 'cbi-section' }, [
		E('h3', {}, _('Перенос настроек')),
		E('p', {}, _('Экспорт включает текущие настройки редактора, имена и MAC устройств из правил. IPv4 назначает принимающий роутер.')),
		E('p', { 'class': 'alert-message warning' }, _('Файл и текст содержат полные ссылки VLESS без шифрования. Храните их как пароль.')),
		E('div', { 'style': ACTION_ROW }, [
			E('button', { 'class': 'btn cbi-button-action', 'click': function() {
				const text = exportPolicy();
				if (!text) return;
				const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
				const link = E('a', { 'href': url, 'download': 'zarap.json' });
				document.body.appendChild(link);
				link.click();
				link.remove();
				window.setTimeout(function() { URL.revokeObjectURL(url); }, 30000);
			} }, _('Скачать JSON')),
			E('button', { 'class': 'btn cbi-button-action', 'click': function() {
				const text = exportPolicy();
				if (!text) return;
				copyToClipboard(text).then(function() {
					ui.addNotification(null, E('p', {}, _('Настройки скопированы в буфер обмена.')), 'info');
				}, function() {
					const area = E('textarea', { 'readonly': '', 'rows': 6, 'style': 'width:100%' });
					area.value = text;
					ui.showModal(_('Скопируйте настройки вручную'), [
						area, E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Закрыть'))
					]);
					area.select();
				});
			} }, _('Скопировать настройки')),
			E('button', { 'class': 'btn cbi-button-action', 'click': importDialog }, _('Импорт настроек'))
		])
	]);
}

function updateRow(name, data, owner, runtimeStatus) {
	const title = name === 'luci-app-zarap' ? 'Zarap' : 'xray-core';
	const installed = data.installed || _('не установлен');
	const action = (!data.installed || (data.checked && data.update_available))
		? E('button', {
			'class': 'btn cbi-button-action',
			'click': ui.createHandlerFn(owner, function() {
				ui.showModal(_('Подтвердите обновление'), [
					E('p', {}, _('APK обновит только компонент %s и необходимые ему зависимости.').format(title)),
					E('div', { 'class': 'right', 'style': ACTION_ROW }, [
						E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Отмена')),
						E('button', {
							'class': 'btn cbi-button-positive important',
							'click': ui.createHandlerFn(owner, async function(ev) {
								ev.currentTarget.disabled = true;
								dom.content(ev.currentTarget, _('Обновление…'));
								const result = await callUpdateComponent(name);
								ui.hideModal();
								if (notify(result, _('%s обновлён').format(title)))
									window.setTimeout(function() { window.location.reload(); }, 1200);
							})
						}, data.installed ? _('Обновить') : _('Установить'))
					])
				]);
			})
		}, data.installed ? _('Обновить') : _('Установить'))
		: E('span', {}, data.checked ? _('Установлена актуальная версия') : _('Сначала проверьте обновления'));

	return E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td' }, title),
		E('td', { 'class': 'td' }, [
			installed,
			name === 'xray-core' ? E('div', {}, statusPill(runtimeStatus && runtimeStatus.running,
				_('процесс работает'), _('процесс остановлен'))) : ''
		]),
		E('td', { 'class': 'td' }, document.createTextNode(data.candidate || '—')),
		E('td', { 'class': 'td' }, action)
	]);
}

return view.extend({
	load: function() {
		return Promise.all([
			L.resolveDefault(callStatus([]), {}),
			L.resolveDefault(callUpdates(false), { components: {} }),
			L.resolveDefault(callLogs(), { logs: '' })
		]);
	},

	render: function(data) {
		const status = data[0] || {};
		const updates = (data[1] && data[1].components) || {};
		const logs = (data[2] && data[2].logs) || '';
		loadState(status);
		fillSuggestedAddresses();

		const page = E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, 'Zarap'),
			tabBar(),
			tabPane('setup', [
				E('div', { 'class': 'cbi-section' }, [
					E('h3', {}, _('Состояние')),
					E('p', { 'class': status.state && status.state.endsWith('_error') ? 'error' : '' }, document.createTextNode(status.message || _('Состояние неизвестно'))),
					E('p', {}, [
						statusPill(status.running, _('xray работает'), _('xray остановлен')),
						statusPill(status.listener, _('TProxy слушает'), _('нет TProxy-порта')),
						statusPill(status.firewall, _('kill switch активен'), _('нет правил firewall')),
						statusPill(status.routing, _('маршрутизация активна'), _('нет policy routing'))
					]),
					E('p', {}, document.createTextNode(status.capture && status.capture.interface
						? _('Захват трафика: интерфейс %s').format(status.capture.interface)
						: _('LAN-интерфейс не определён'))),
					E('div', { 'class': 'right', 'style': ACTION_ROW }, [
						E('button', {
							'class': 'btn cbi-button-action',
							'disabled': status.enabled ? null : '',
							'title': status.enabled ? '' : _('Сначала включите Zarap'),
							'click': ui.createHandlerFn(this, async function() {
								if (notify(await callRestart(), _('Zarap перезапущен')))
									window.location.reload();
							})
						}, _('Перезапустить')),
						E('button', {
							'class': 'btn cbi-button-negative',
							'disabled': status.enabled ? null : '',
							'title': status.enabled ? _('Выключить Zarap до ручного включения. Kill switch останется активным') : _('Zarap уже выключен'),
							'click': ui.createHandlerFn(this, async function() {
								if (notify(await callStop(), _('Zarap остановлен; kill switch для выбранных устройств сохранён')))
									window.location.reload();
							})
						}, _('Остановить'))
					])
				]),

				E('div', { 'class': 'cbi-section' }, [
					E('h3', {}, _('Подключения')),
					E('p', {}, _('Добавленное подключение сразу доступно в правилах, а на роутер попадает при применении. Ссылка в таблице скрыта: показать её можно кнопкой.')),
					E('table', { 'class': 'table', 'id': 'zarap-outbounds' }, [
						E('thead', {}, E('tr', { 'class': 'tr table-titles' }, [
							E('th', { 'class': 'th' }, _('Тег')),
							E('th', { 'class': 'th' }, _('Название')),
							E('th', { 'class': 'th' }, _('Ссылка')),
							E('th', { 'class': 'th' }, _('Состояние')),
							E('th', { 'class': 'th' }, '')
						])),
						E('tbody', { 'id': 'zarap-outbounds-body' }, renderOutbounds(this))
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'zarap-link' }, _('Добавить подключение')),
						E('div', { 'class': 'cbi-value-field' }, [
							E('input', {
								'id': 'zarap-link', 'class': 'cbi-input-password', 'type': 'password',
								'autocomplete': 'off', 'style': 'width:100%', 'placeholder': 'vless://…'
							}),
							E('div', { 'style': ACTION_ROW }, [
								E('button', {
									'id': 'zarap-add-outbound',
									'class': 'btn cbi-button-add',
									// Nothing leaves the browser here. The connection is named
									// and listed on the page; its link goes to the router with
									// the apply, together with the rules that point at it.
									'click': ui.createHandlerFn(this, function() {
										const field = document.querySelector('#zarap-link');
										const link = field.value.trim();
										if (!link) {
											ui.addNotification(null, E('p', {}, _('Вставьте ссылку VLESS Reality')), 'error');
											field.focus();
											return;
										}
										const tag = allocateTag();
										if (!tag) {
											ui.addNotification(null, E('p', {}, _('Слишком много подключений')), 'error');
											return;
										}
										// The name comes from the router's reading of the link,
										// so the row is nameless until it is applied.
										state.outbounds.push({ tag: tag, label: '', link: link, pending: true });
										// Emptied, or the same link would go out a second time as
										// another connection when the configuration is applied.
										field.value = '';
										ui.addNotification(null, E('p', {}, _('Подключение добавлено: его уже можно выбрать в правиле. На роутер оно попадёт при применении')), 'info');
										refresh();
									})
								}, _('Добавить'))
							])
						])
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'zarap-bootstrap-dns' }, _('Резолвер адреса сервера')),
						E('div', { 'class': 'cbi-value-field' }, [
							E('input', {
								'id': 'zarap-bootstrap-dns', 'class': 'cbi-input-text',
								'style': 'width:100%', 'placeholder': 'local',
								'value': state.bootstrapDns,
								'change': function(ev) { state.bootstrapDns = ev.target.value.trim(); }
							}),
							E('div', { 'id': 'zarap-bootstrap-note' }, bootstrapNote()),
							E('div', { 'class': 'cbi-value-description' },
								_('Нужен, когда в ссылке подключения указан домен, а не адрес: имя сервера надо разрешить прежде, чем до него дозвониться, и через сам туннель это сделать нельзя. По умолчанию local — резолвер самого роутера, тот же, которым пользуются устройства сети. Остальные формы: https:// (DoH, например https://1.1.1.1/dns-query), tcp:// и udp:// — открытый запрос. Адрес только IPv4: резолвер, заданный именем, создаёт петлю. Для этого поля DoT недоступен.'))
						])
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'zarap-tunnel-dns' }, _('Резолвер через подключение')),
						E('div', { 'class': 'cbi-value-field' }, [
							E('input', {
								'id': 'zarap-tunnel-dns', 'class': 'cbi-input-text',
								'style': 'width:100%', 'placeholder': 'https://1.1.1.1/dns-query',
								'value': state.tunnelDns,
								'change': function(ev) { state.tunnelDns = ev.target.value.trim(); }
							}),
							E('div', { 'class': 'cbi-value-description' },
								_('Для устройств с выборочными правилами. При выборе DoH запросы A и AAAA для доменов из правил идут по HTTPS. Остальные типы записей идут через туннель по TCP/53 без шифрования после выхода с VPS.'))
						])
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'zarap-full-tunnel-dns' }, _('DNS полного туннеля (DoT)')),
						E('div', { 'class': 'cbi-value-field' }, [
							E('input', {
								'id': 'zarap-full-tunnel-dns', 'class': 'cbi-input-text',
								'style': 'width:100%', 'placeholder': DEFAULT_DOT,
								'value': state.fullTunnelDns,
								'change': function(ev) { state.fullTunnelDns = ev.target.value.trim() || DEFAULT_DOT; }
							}),
							E('div', { 'style': 'display:flex;gap:.5em;margin-top:.4em' }, [
								dotPreset('Cloudflare', DEFAULT_DOT),
								dotPreset('Quad9', 'tls://9.9.9.9:853#dns.quad9.net')
							]),
							E('div', { 'class': 'cbi-value-description' },
								_('Для устройств с безусловным правилом на подключение. Запросы TCP/UDP на порт 53 шифруются от роутера до резолвера через VLESS устройства. Укажите tls://IPv4:порт#имя-сертификата. Если оставить поле пустым, Zarap выберет Cloudflare. При ошибке TLS или туннеля запросы блокируются. Локальные имена dnsmasq недоступны.'))
						])
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'zarap-resolve-all' }, _('Резолвить имена через подключение')),
						E('div', { 'class': 'cbi-value-field' }, [
							E('input', { 'id': 'zarap-resolve-all', 'type': 'checkbox',
								'checked': state.resolveAll ? '' : null }),
							E('div', { 'class': 'cbi-value-description' },
								_('На устройства с полным туннелем эта настройка не влияет. Для остальных устройств Zarap принимает запросы от dnsmasq. Для A и AAAA домены из правил и geosite-списков резолвятся через свои подключения, а всё остальное — напрямую, через поле «Резолвер адреса сервера». Ограничение xray-core: не-IP запросы (TXT, MX, SRV, HTTPS) для ручных доменов идут через свой выход, а для geosite-списков и доменов без ручного правила — через первый выход обычным TCP/UDP DNS без DoH. Нужно там, где имена подменяет кто-то ещё: соседний роутер с FakeIP или провайдер. Без этого списки .dat остаются без DNS вовсе — тысячи имён в dnsmasq не перечислить. Цена: пока Zarap выключен или xray не поднялся, внешних имён в сети нет. Прежние настройки dnsmasq запоминаются и возвращаются при выключении Zarap и при удалении пакета. Резолвер адреса сервера при этом не может быть local — получилась бы петля.'))
						])
					]),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'zarap-enabled' }, _('Включить Zarap')),
						E('div', { 'class': 'cbi-value-field' }, [
							E('input', { 'id': 'zarap-enabled', 'type': 'checkbox', 'checked': state.enabled ? '' : null })
						])
					])
				]),

				E('div', { 'class': 'cbi-section' }, [
					E('h3', {}, _('Правила')),
					E('p', {}, _('Применяется первое подходящее правило. Условия «Откуда» и «Куда» соединяются через «и»: правило срабатывает, когда трафик пришёл от названного устройства и идёт к названному месту. Устройство, названное правилом, остаётся под kill switch даже при выключенном Zarap: прямой доступ возвращает только удаление правила.')),
					E('p', { 'id': 'zarap-dns-note' }, renderDnsNote()),
					E('table', { 'class': 'table', 'id': 'zarap-rules' }, [
						E('thead', {}, E('tr', { 'class': 'tr table-titles' }, [
							E('th', { 'class': 'th' }, '#'),
							E('th', { 'class': 'th' }, _('Откуда')),
							E('th', { 'class': 'th' }, _('Куда')),
							E('th', { 'class': 'th' }, _('Цель')),
							E('th', { 'class': 'th' }, '')
						])),
						E('tbody', { 'id': 'zarap-rules-body' }, renderRules(this))
					]),
					E('div', { 'style': ACTION_ROW }, [
						E('button', {
							'id': 'zarap-add-rule',
							'class': 'btn cbi-button-add',
							'click': ui.createHandlerFn(this, function() {
								state.rules.push({
									clients: [], domains: [], rule_sets: [], ip_cidr: [], ports: [], network: '',
									target: state.outbounds.length
										? state.outbounds[0].tag : 'direct'
								});
								refresh();
							})
						}, _('Добавить правило'))
					]),
					E('p', { 'id': 'zarap-final' }, finalRow(this))
				]),

				E('div', { 'class': 'cbi-section' }, [
					E('h3', {}, _('Списки правил')),
					E('p', {}, _('Добавьте источник .dat один раз. В каждом правиле нажмите «Куда…» и выберите нужные категории. При добавлении файл загружается в оперативную память. На флеш-память записываются только файлы, используемые в правилах.')),
					status.geodata_rollback ? E('p', { 'class': 'error', 'id': 'zarap-geodata-warning' }, _('В журнале Xray есть ошибка автообновления списков. Xray начал откат. Проверьте категории и журнал.')) : '',
					E('table', { 'class': 'table', 'id': 'zarap-rulesets' }, [
						E('thead', {}, E('tr', { 'class': 'tr table-titles' }, [
							E('th', { 'class': 'th' }, _('Название')),
							E('th', { 'class': 'th' }, _('Тип, размер и категории')),
							E('th', { 'class': 'th' }, _('Адрес')),
							E('th', { 'class': 'th' }, _('Состояние')),
							E('th', { 'class': 'th' }, '')
						])),
						E('tbody', { 'id': 'zarap-rulesets-body' }, renderRulesets(this))
					]),
					E('p', { 'id': 'zarap-ruleset-detour-row' }, rulesetDetourRow()),
					E('p', { 'id': 'zarap-cache' }, renderCache()),
					E('p', { 'id': 'zarap-ruleset-refresh' }, rulesetRefreshRow(this)),
					E('div', { 'class': 'cbi-value' }, [
						E('label', { 'class': 'cbi-value-title', 'for': 'zarap-ruleset-url' }, _('Добавить источник')),
						E('div', { 'class': 'cbi-value-field' }, [
							E('small', {}, _('Загрузка начнётся сразу через выбранное выше подключение. Если GitHub недоступен напрямую, сначала выберите прокси.')),
							E('div', { 'style': ACTION_ROW }, DAT_PRESETS.map(source =>
								E('button', { 'type': 'button', 'class': 'btn', 'data-preset': source.kind,
									'title': source.url, 'click': () => addSource(source) }, '+ ' + source.label))),
							E('p', { 'id': 'zarap-inspecting', 'role': 'status' }),
							E('input', {
								'id': 'zarap-ruleset-url', 'class': 'cbi-input-text',
								'style': 'width:100%', 'placeholder': 'https://example.org/geosite.dat'
							}),
							E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:.5em;margin-top:.5em' }, [
								E('select', { 'id': 'zarap-ruleset-kind', 'class': 'cbi-input-select' }),
								E('input', { 'id': 'zarap-ruleset-label', 'class': 'cbi-input-text',
									'placeholder': _('Название') })
							]),
							E('div', { 'style': ACTION_ROW }, [
								E('button', {
									'id': 'zarap-add-ruleset',
									'class': 'btn cbi-button-add',
									'click': ui.createHandlerFn(this, async function() {
										const url = document.querySelector('#zarap-ruleset-url');
										const kind = document.querySelector('#zarap-ruleset-kind');
										const label = document.querySelector('#zarap-ruleset-label');
										const address = url.value.trim();
										if (!validSourceUrl(address)) {
											const message = address.startsWith('https://') && address.length > 'https://'.length
												? _('В адресе списка недопустимы пробелы, кавычки, угловые скобки и обратная косая черта. Используйте URL-кодирование.')
												: _('Введите полный адрес списка, начиная с https://');
											ui.addNotification(null, E('p', {}, message), 'error');
											url.focus();
											return;
										}
										if (await addSource({ url: address, kind: kind.value, label: label.value.trim() })) {
											url.value = '';
											label.value = '';
										}
									})
								}, _('Добавить'))
							])
						])
					])
				]),

				E('div', { 'class': 'cbi-section' }, [
					E('h3', {}, _('Устройства')),
					E('p', {}, _('Весь трафик локальной сети проходит через Zarap. Адрес можно менять только у устройств, названных правилом: Zarap держит для них статическую DHCP-аренду, на которую правило и опирается.')),
					E('table', { 'class': 'table', 'id': 'zarap-devices' }, [
						E('thead', {}, E('tr', { 'class': 'tr table-titles' }, [
							E('th', { 'class': 'th' }, _('Имя')),
							E('th', { 'class': 'th' }, _('MAC')),
							E('th', { 'class': 'th' }, _('Статический IPv4')),
							E('th', { 'class': 'th' }, _('Куда идёт')),
							E('th', { 'class': 'th' }, _('Состояние'))
						])),
						E('tbody', { 'id': 'zarap-devices-body' }, renderDevices())
					]),
					E('div', { 'class': 'cbi-page-actions', 'style': ACTION_ROW }, [
						E('button', {
							'class': 'btn cbi-button-neutral',
							'click': ui.createHandlerFn(this, async function() {
								if (!readyToSend())
									return;
								notify(await callValidate(submittedOutbounds(), state.rules,
									state.rulesets, state.rulesetDetour, state.rulesetInterval,
									bootstrapValue(), resolveAllValue(), tunnelValue(), fullTunnelValue(),
									leasedClients(), state.final),
									_('Конфигурация корректна'));
							})
						}, _('Проверить конфигурацию')),
						E('button', {
							'class': 'btn cbi-button-save important',
							'click': ui.createHandlerFn(this, async function(ev) {
								if (!readyToSend())
									return;
								ev.currentTarget.disabled = true;
								const result = await callApply(
									document.querySelector('#zarap-enabled').checked,
									submittedOutbounds(),
									state.rules,
									state.rulesets,
									state.rulesetDetour,
									state.rulesetInterval,
									bootstrapValue(),
									resolveAllValue(),
									tunnelValue(),
									fullTunnelValue(),
									leasedClients(),
									state.final
								);
								if (notify(result, _('Конфигурация применена'))) {
									if ((result.clients || []).some(function(client) { return client.reconnect_required; }))
										ui.addNotification(null, E('p', _('Статический IPv4 изменён. Переподключите отмеченное устройство к Wi-Fi вручную.')), 'warning');
									window.setTimeout(function() { window.location.reload(); }, 700);
								}
								else
									ev.currentTarget.disabled = false;
							})
						}, _('Сохранить и применить'))
					])
				])
			]),
			tabPane('maintenance', [
				transferSection(),
				E('div', { 'class': 'cbi-section' }, [
					E('h3', {}, _('Компоненты и обновления')),
					E('p', {}, _('Проверка выполняется одновременно для Zarap и xray-core через настроенные APK-репозитории.')),
					E('table', { 'class': 'table' }, [
						E('tr', { 'class': 'tr table-titles' }, [
							E('th', { 'class': 'th' }, _('Компонент')),
							E('th', { 'class': 'th' }, _('Установлено')),
							E('th', { 'class': 'th' }, _('Доступно')),
							E('th', { 'class': 'th' }, _('Действие'))
						]),
						E('tbody', { 'id': 'zarap-components-body' }, [
							updateRow('luci-app-zarap', updates['luci-app-zarap'] || {}, this, status),
							updateRow('xray-core', updates['xray-core'] || {}, this, status)
						])
					]),
					E('div', { 'class': 'right', 'style': ACTION_ROW }, E('button', {
						'class': 'btn cbi-button-action',
						'click': ui.createHandlerFn(this, async function(ev) {
							ev.currentTarget.disabled = true;
							dom.content(ev.currentTarget, E('span', {}, _('Обновление списков…')));
							const result = await callUpdates(true);
							if (notify(result, _('Списки репозиториев обновлены'))) {
								const components = result.components || {};
								dom.content(document.querySelector('#zarap-components-body'), [
									updateRow('luci-app-zarap', components['luci-app-zarap'] || {}, this, status),
									updateRow('xray-core', components['xray-core'] || {}, this, status)
								]);
							}
							dom.content(ev.currentTarget, _('Проверить обновления'));
							ev.currentTarget.disabled = false;
						})
					}, _('Проверить обновления')))
				]),

				E('div', { 'class': 'cbi-section' }, [
					E('h3', {}, _('Журнал')),
					E('div', { 'class': 'right', 'style': ACTION_ROW }, [
						E('button', {
							'id': 'zarap-copy-logs',
							'class': 'btn cbi-button-action',
							'disabled': logs ? null : '',
							'title': logs ? _('Секреты в журнале уже скрыты') : _('Журнал пуст'),
							// Not ui.createHandlerFn: the fallback copy must run inside the
							// click gesture, which an async wrapper would lose.
							'click': function(ev) {
								const button = ev.currentTarget;
								copyToClipboard(logs).then(function() {
									ui.addNotification(null, E('p', {}, _('Журнал скопирован в буфер обмена')), 'info');
								}, function() {
									ui.addNotification(null, E('p', {}, _('Не удалось скопировать журнал. Выделите текст и скопируйте вручную.')), 'error');
								});
								button.blur();
							}
						}, _('Скопировать журнал'))
					]),
					E('pre', { 'style': 'max-height:24em;overflow:auto;white-space:pre-wrap' }, document.createTextNode(logs || _('Записей пока нет')))
				])
			])

		]);

		// The pane markup only exists once render has returned, so the first
		// selection has to wait for the page to be in the document.
		window.setTimeout(function() {
			selectTab('setup');
			const kind = document.querySelector('#zarap-ruleset-kind');
			if (kind)
				dom.content(kind, [
					E('option', { 'value': 'geosite' }, _('geosite (домены)')),
					E('option', { 'value': 'geoip' }, _('geoip (IP)'))
				]);
		}, 0);
		return page;
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
