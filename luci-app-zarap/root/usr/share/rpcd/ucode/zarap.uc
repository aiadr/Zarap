#!/usr/bin/env ucode

'use strict';

import { access, chmod, lsdir, lstat, mkdir, open, popen, readfile, rename, stat, unlink, writefile } from 'fs';
import { urldecode, urldecode_params } from 'luci.http';
import { connect } from 'ubus';
import { cursor } from 'uci';

const CONFIG = '/etc/zarap/xray.json';
// Каталог, в котором лежат .dat-файлы списков (XRAY_LOCATION_ASSET). На
// постоянном разделе, чтобы переживать перезагрузку; xray обновляет файлы
// через встроенный блок geodata и горячо перечитывает их без рестарта.
const ASSETS_DIR = '/etc/zarap/assets';
const PREVIEW_DIR = '/var/run/zarap-preview';
const ASSETS_BACKUP_DIR = '/etc/zarap/.assets.bak';
const CONFIG_TMP = '/etc/zarap/.xray.tmp.json';
const FETCH_CONFIG_TMP = PREVIEW_DIR + '/.fetch-xray.json';
const FETCH_SOCKS_PORT = 17893;
const NFT_CONFIG = '/etc/nftables.d/90-zarap.nft';
const NFT_TMP = '/etc/nftables.d/.90-zarap.nft.tmp';
const NFT_CHECK = '/tmp/zarap-nft-check.conf';
const NFT_SYNC = '/tmp/zarap-nft-sync.conf';
const UCI_CANDIDATE = '/etc/config/.zarap-candidate';
const UCI_CANDIDATE_DELTA = '/tmp/.zarap-uci';
const UCI_CONFIGS = ['zarap', 'dhcp', 'xray'];
const COMPONENTS = { 'luci-app-zarap': true, 'xray-core': true };
const LOCK_FILE = '/var/lock/zarap.lock';
// Seconds a freshly started xray gets to open its TProxy port. Kept well
// inside the LuCI RPC deadline.
const LISTENER_WAIT = 5;

// Keep these in sync with policy routing in /etc/init.d/zarap.
const CAPTURE_PORT = 7893;
const MARK = '0x5a52';
const ROUTE_TABLE = 2022;
const INBOUND_TAG = 'zarap-tproxy';
// DNS-слушатель для доменов, названных правилами: dnsmasq пересылает их сюда,
// xray резолвит их через то же подключение, куда отправляет трафик.
const DNS_TAG = 'zarap-dns';
const DNS_PORT = 5353;
const CLIENT_DNS_DEFAULT = 'tls://1.1.1.1:853#one.one.one.one';
const CLIENT_DNS_PORT = 7894;
const CLIENT_DNS_TAG = 'zarap-client-dns';
const DNS_OUT_TAG = 'dns-out';
const DNS_UPSTREAM = '1.1.1.1';
const BOOTSTRAP_TAG = 'dns_bootstrap';
const BOOTSTRAP_DEFAULT = 'local';
// Встроенный DNS xray-core поддерживает DoH (https://), TCP (tcp://) и UDP (udp://),
// плюс local (localhost). DoT (tls://) встроенный DNS xray не поддерживает.
const BOOTSTRAP_SCHEMES = { https: true, udp: true, tcp: true };
const TUNNEL_DEFAULT = 'https://' + DNS_UPSTREAM + '/dns-query';
const RULESET_INTERVAL_DEFAULT = '1d';

// Outbound section names double as xray tags, so they have to stay clear of
// the tags Zarap and xray give their own meanings.
const RESERVED_TAGS = {
	direct: true, block: true, dns: true, [DNS_OUT_TAG]: true, main: true,
	[INBOUND_TAG]: true, [DNS_TAG]: true, [CLIENT_DNS_TAG]: true, [BOOTSTRAP_TAG]: true
};

function result_error(message, details, kind) {
	return { ok: false, error: message, details: details || '', kind: kind || 'operation_error' };
}

function input_error(message) {
	return result_error(message, '', 'input_error');
}

function capture(command) {
	let fd = popen(command, 'r');
	if (!fd)
		return { code: -1, output: '' };

	let output = fd.read('all') || '';
	return { code: fd.close(), output: trim(output) };
}

function acquire_lock() {
	let fd = open(LOCK_FILE, 'w');
	if (!fd || !fd.lock('xn')) {
		if (fd) fd.close();
		return null;
	}
	return fd;
}

function release_lock(fd) {
	if (!fd) return;
	fd.lock('u');
	fd.close();
}

// Hold the same advisory lock across preparation, activation and rollback.
// Returning from a handler early must not leave the rpcd worker locked.
function locked(handler) {
	return function(request) {
		let lock = acquire_lock();
		if (!lock)
			return result_error('Другая операция Zarap уже выполняется');
		let result;
		try {
			result = handler(request);
		}
		catch (e) {
			release_lock(lock);
			die(e);
		}
		release_lock(lock);
		return result;
	};
}

function normalize_mac(value) {
	let mac = uc(trim('' + (value || '')));
	return match(mac, /^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/) ? mac : null;
}

function is_private_mac(mac) {
	return !!match(mac || '', /^[0-9A-F][2367ABEF]:/);
}

function valid_ipv4(value) {
	if (!match(value || '', /^[0-9]{1,3}(\.[0-9]{1,3}){3}$/))
		return false;

	for (let part in split(value, '.'))
		if (int(part) < 0 || int(part) > 255)
			return false;

	return true;
}

// Имя, которое перед звонком придётся резолвить, — в отличие от адреса, который
// набирается как есть. IPv6-литерал ссылка отдаёт без скобок, и опознать его
// можно по двоеточию: в имени его быть не может.
function is_domain(value) {
	let text = trim('' + (value || ''));
	return text != '' && !valid_ipv4(text) && index(text, ':') < 0;
}

// A destination range as xray-core wants it: a bare address is its own /32, and
// a prefix keeps whatever mask it came with. IPv6 is refused by name rather than
// by the generic "некорректный": it is not routed and not handed out, so an
// entry for it would sit in the configuration doing nothing.
function normalize_cidr(value) {
	let text = trim('' + (value || ''));
	if (index(text, ':') >= 0)
		return { error: 'IPv6-диапазон ' + text + ' не поддерживается: IPv6 не маршрутизируется и в LAN не раздаётся' };

	let parts = split(text, '/');
	let address = parts[0] || '';
	if (!valid_ipv4(address) || length(parts) > 2)
		return { error: 'Некорректный диапазон адресов: ' + (text || '—') };
	if (length(parts) == 1)
		return { value: address + '/32' };
	if (!match(parts[1], /^[0-9]{1,2}$/) || int(parts[1]) > 32)
		return { error: 'Некорректная маска в диапазоне: ' + text };
	return { value: address + '/' + int(parts[1]) };
}

// A domain as the user writes it. `example.com` means the name and everything
// under it, `.example.com` means the subdomains alone; the generator turns one
// entry into `domain:` or `regexp:` as xray-core wants. Keyword matching is not
// offered: half the internet lives inside a substring of the other half.
function normalize_domain(value) {
	let text = lc(trim('' + (value || '')));
	if (text == '')
		return { error: 'Пустая запись в списке доменов' };
	if (index(text, '://') >= 0 || index(text, '/') >= 0)
		return { error: 'Домен пишется без схемы и пути: ' + text };
	if (index(text, '*') >= 0)
		return { error: 'Звёздочка не нужна: ' + text + ' — запись и так покрывает поддомены. Для одних поддоменов начните с точки' };
	if (!match(text, /^[!-~]+$/))
		return { error: 'Домен ' + text + ' записан не ASCII: укажите его в punycode (xn--…)' };
	if (length(text) > 253)
		return { error: 'Домен длиннее 253 символов' };
	if (!match(text, /^\.?[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+$/))
		return { error: 'Некорректный домен: ' + text };
	return { value: text };
}

// One port or a range, kept in the form it was written: the generator splits
// them into `port` and `port_range`, which is where the difference matters.
function normalize_port(value) {
	let text = trim('' + (value || ''));
	let bounds = split(text, ':');
	if (length(bounds) > 2)
		return { error: 'Некорректный порт: ' + (text || '—') };

	let numbers = [];
	for (let bound in bounds) {
		if (!match(bound, /^[0-9]{1,5}$/) || int(bound) < 1 || int(bound) > 65535)
			return { error: 'Порт должен быть от 1 до 65535: ' + (text || '—') };
		push(numbers, int(bound));
	}
	if (length(numbers) == 2 && numbers[0] > numbers[1])
		return { error: 'В диапазоне портов начало больше конца: ' + text };
	return { value: length(numbers) == 2 ? numbers[0] + ':' + numbers[1] : '' + numbers[0] };
}

function parse_vless(link) {
	link = trim('' + (link || ''));

	// The fragment carries the name the client gave the connection. Take it
	// before the filter below, which would eat the spaces in it, and keep it
	// readable: it is shown back to the user and stored in uci, so control
	// characters have to go and the length needs a bound.
	let name = '';
	let fragment_at = index(link, '#');
	if (fragment_at >= 0) {
		name = trim(replace(urldecode(substr(link, fragment_at + 1)) || '', /[[:cntrl:]]/g, ''));
		if (length(name) > 64)
			name = trim(substr(name, 0, 64));
		link = substr(link, 0, fragment_at);
	}

	// Links arrive pasted from chats and web pages, which slip in non-breaking
	// spaces, zero-width characters and a leading BOM. A stray one next to the
	// port made it read as "443 " and the link was rejected for an out-of-range
	// port. Everything a link needs outside the fragment is printable ASCII.
	link = replace(link, /[^!-~]+/g, '');

	if (!match(link, /^vless:\/\//))
		return input_error('Ссылка должна начинаться с vless://');

	let query_at = index(link, '?');
	let rest = query_at >= 0 ? substr(link, 8, query_at - 8) : substr(link, 8);
	let query = query_at >= 0 ? substr(link, query_at + 1) : '';

	// RFC 3986: the authority ends at the first '/'. Share links routinely
	// carry an empty path there, and leaving it in put the slash inside the
	// port and rejected the link.
	let path_at = index(rest, '/');
	let authority = path_at >= 0 ? substr(rest, 0, path_at) : rest;
	let at = rindex(authority, '@');
	if (at <= 0)
		return input_error('В ссылке отсутствуют UUID или адрес сервера');

	let uuid = lc(urldecode(substr(authority, 0, at)) || '');
	let endpoint = substr(authority, at + 1);
	let server, port_text;

	if (substr(endpoint, 0, 1) == '[') {
		let closing = index(endpoint, ']');
		if (closing < 2 || substr(endpoint, closing + 1, 1) != ':')
			return input_error('Некорректный IPv6-адрес сервера');
		server = substr(endpoint, 1, closing - 1);
		port_text = substr(endpoint, closing + 2);
	}
	else {
		let colon = rindex(endpoint, ':');
		if (colon <= 0)
			return input_error('В ссылке отсутствует порт сервера');
		server = urldecode(substr(endpoint, 0, colon)) || '';
		port_text = substr(endpoint, colon + 1);
	}

	let port = int(port_text);
	if (!match(uuid, /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/))
		return input_error('Некорректный UUID');
	if (!match(server, /^[A-Za-z0-9._:-]+$/))
		return input_error('Некорректный адрес сервера');
	if (!match(port_text, /^[0-9]+$/) || port < 1 || port > 65535)
		return input_error('Порт сервера должен быть от 1 до 65535');

	let params = urldecode_params(query);
	let security = lc(params.security || '');
	let transport = lc(params.type || 'tcp');
	let flow = params.flow || '';
	let encryption = lc(params.encryption || 'none');
	let sni = params.sni || params.serverName || '';
	let public_key = params.pbk || params.publicKey || '';
	let short_id = params.sid || params.shortId || '';
	let fingerprint = params.fp || 'chrome';

	if (security != 'reality')
		return input_error('MVP поддерживает только VLESS Reality');
	if (transport != 'tcp')
		return input_error('MVP поддерживает только транспорт TCP');
	if (flow != '' && flow != 'xtls-rprx-vision')
		return input_error('Поддерживается только flow xtls-rprx-vision');
	if (encryption != '' && encryption != 'none')
		return input_error('Для VLESS параметр encryption должен быть none');
	if (!match(sni, /^[A-Za-z0-9.-]+$/))
		return input_error('В Reality-ссылке отсутствует корректный SNI');
	if (!match(public_key, /^[A-Za-z0-9_-]{32,64}$/))
		return input_error('В Reality-ссылке отсутствует корректный публичный ключ');
	if (short_id != '' && !match(short_id, /^[0-9A-Fa-f]{2,32}$/))
		return input_error('Short ID должен быть чётной шестнадцатеричной строкой');
	if (length(short_id) % 2 != 0)
		return input_error('Short ID должен содержать чётное число символов');
	if (!match(fingerprint, /^[A-Za-z0-9_-]+$/))
		return input_error('Некорректный fingerprint');

	return {
		ok: true,
		config: {
			name: name,
			server: server,
			server_port: port,
			uuid: uuid,
			flow: flow,
			server_name: sni,
			public_key: public_key,
			short_id: short_id,
			fingerprint: fingerprint
		}
	};
}

function validate_clients(clients) {
	if (clients == null)
		clients = [];
	if (type(clients) != 'array')
		return input_error('Список устройств имеет неверный формат');

	let result = [], seen_mac = {}, seen_ip = {};
	for (let client in clients) {
		let mac = normalize_mac(client?.mac);
		let ip = trim('' + (client?.ip || ''));
		let name = trim('' + (client?.name || ''));

		if (!mac)
			return input_error('У одного из устройств некорректный MAC-адрес');
		if (is_private_mac(mac))
			return input_error('Устройство ' + mac + ' использует приватный MAC. Отключите рандомизацию MAC для этой Wi-Fi-сети.');
		if (!valid_ipv4(ip))
			return input_error('Для устройства ' + mac + ' нужен корректный статический IPv4-адрес');
		if (seen_mac[mac] || seen_ip[ip])
			return input_error('MAC- и IPv4-адреса выбранных устройств не должны повторяться');

		seen_mac[mac] = true;
		seen_ip[ip] = true;
		push(result, { mac: mac, ip: ip, name: name || ('zarap-' + replace(mac, /:/g, '')) });
	}

	return { ok: true, clients: result };
}

// ucode resolves a name where the call is compiled, not where it runs, and it
// does not hoist function declarations: a function called from above its own
// definition is looked up as a global, is not found, and raises an exception the
// whole way out — which rpcd can only report as "Unspecified error (9)". Both
// helpers below are therefore defined before validate_outbounds, their first
// caller, rather than next to the other uci readers further down.
function valid_outbound_tag(tag) {
	return !!match(tag || '', /^out_[0-9]+$/) && !RESERVED_TAGS[tag];
}

function saved_outbounds() {
	let uci = cursor(), outbounds = [];
	uci.load('zarap');
	uci.foreach('zarap', 'outbound', function(section) {
		let tag = section['.name'];
		if (!valid_outbound_tag(tag))
			return;
		push(outbounds, {
			tag: tag,
			label: section.label || '',
			server: section.server || '',
			server_port: int(section.server_port || 0),
			uuid: section.uuid || '',
			flow: section.flow || '',
			server_name: section.server_name || '',
			public_key: section.public_key || '',
			short_id: section.short_id || '',
			fingerprint: section.fingerprint || 'chrome'
		});
	});
	return outbounds;
}

// Every entry arrives named and with its link. The tag is what a rule points
// at, so it has to exist while the page is still being edited, long before an
// apply — which is why the page names a connection the moment it adds one, and
// why naming one here as well would be a second allocator for one fact.
function validate_outbounds(input) {
	if (input == null)
		input = [];
	if (type(input) != 'array')
		return input_error('Список подключений имеет неверный формат');

	let taken = {}, result = [];
	for (let entry in input) {
		let tag = trim('' + (entry?.tag || ''));
		let link = trim('' + (entry?.link || ''));
		let label = trim(replace('' + (entry?.label || ''), /[[:cntrl:]]/g, ''));

		if (!tag)
			return input_error('Подключение прислано без имени');
		if (!valid_outbound_tag(tag))
			return input_error('Некорректное имя подключения: ' + tag);
		if (taken[tag])
			return input_error('Подключения не должны повторяться: ' + tag);
		taken[tag] = true;
		if (!link)
			return input_error('Для подключения ' + tag + ' нужна VLESS Reality-ссылка');

		let parsed = parse_vless(link);
		if (!parsed.ok)
			return parsed;
		let config = parsed.config;
		if (!label)
			label = config.name;
		if (length(label) > 64)
			label = trim(substr(label, 0, 64));
		push(result, {
			tag: tag,
			label: label,
			server: config.server,
			server_port: config.server_port,
			uuid: config.uuid,
			flow: config.flow,
			server_name: config.server_name,
			public_key: config.public_key,
			short_id: config.short_id,
			fingerprint: config.fingerprint || 'chrome'
		});
	}
	return { ok: true, outbounds: result };
}

function valid_ruleset_tag(tag) {
	return !!match(tag || '', /^rs_[0-9]+$/);
}

// Источник описывается один раз. В правилах храним ссылки rs_N:категория.
function validate_rulesets(input) {
	if (input == null)
		input = [];
	if (type(input) != 'array')
		return input_error('Список наборов правил имеет неверный формат');

	let taken = {}, urls = {}, result = [];
	for (let entry in input) {
		let tag = trim('' + (entry?.tag || ''));
		if (!valid_ruleset_tag(tag))
			return input_error('Некорректное имя набора правил: ' + (tag || '—'));
		if (taken[tag])
			return input_error('Наборы правил не должны повторяться: ' + tag);
		taken[tag] = true;

		let url = trim('' + (entry?.url || ''));
		// Модуль geodata в xray-core принимает только https:// (http://
		// отклоняется на сборке конфигурации).
		if (!match(url, /^https:\/\/[!-~]+$/) || match(url, /[[:cntrl:][:space:]<>"'\\]/))
			return input_error('Адрес набора ' + tag + ' должен начинаться с https:// и не содержать пробелов, кавычек, угловых скобок или обратной косой черты');

		let kind = lc(trim('' + (entry?.kind || 'geosite')));
		if (kind != 'geosite' && kind != 'geoip')
			return input_error('Тип набора ' + tag + ' должен быть geosite (домены) или geoip (IP)');

		if (urls[url])
			return input_error('Этот источник уже добавлен. Выберите категории в правиле.');
		urls[url] = true;
		if (entry?.category)
			return input_error('Категории задаются в правиле. Обновите страницу Zarap.');

		let label = trim(replace('' + (entry?.label || ''), /[[:cntrl:]]/g, ''));
		if (length(label) > 64)
			label = trim(substr(label, 0, 64));

		push(result, {
			tag: tag, label: label, url: url,
			kind: kind
		});
	}
	return { ok: true, rulesets: result };
}

// Через что качать — один выбор на все списки сразу. В xray-core у блока
// geodata ровно одно поле outbound на все assets.
function validate_ruleset_detour(value, tags) {
	let detour = trim('' + (value || ''));
	if (detour == '')
		detour = 'direct';
	if (detour != 'direct' && !tags[detour])
		return input_error('Списки правил скачиваются через несуществующее подключение: ' + detour);
	return { ok: true, detour: detour };
}

// Расписание автообновления — одно на все списки сразу, потому что у блока
// geodata в xray-core ровно одно поле cron на все assets.
function validate_ruleset_interval(value) {
	if (value == null)
		return { ok: true, interval: RULESET_INTERVAL_DEFAULT };
	let interval = lc(trim('' + value));
	if (interval == '' || interval == 'off')
		return { ok: true, interval: '' };
	if (!match(interval, /^[0-9]{1,4}[hd]$/))
		return input_error('Интервал обновления списков пишется как 12h или 1d');
	return { ok: true, interval: interval };
}

// Разбор DNS-резолвера в форму, понятную генератору xray-core.
// Поддерживаются https:// (DoH), tcp://, udp:// (голый IPv4 читается как udp://)
// и local (только для bootstrap). DoT (tls://) и #server_name встроенный DNS
// xray-core не поддерживает, а домен вместо IPv4 создал бы петлю резолва.
function parse_resolver(value, fallback, allow_local, label) {
	let text = trim('' + (value || ''));
	if (text == '')
		text = fallback;
	if (lc(text) == 'local') {
		if (!allow_local)
			return input_error(label + ': local здесь не имеет смысла — резолвер спрашивается ' +
				'через подключение, а local читает /etc/resolv.conf роутера');
		return { ok: true, value: 'local', scheme: 'local', host: '', port: 0, path: '' };
	}

	let scheme = 'udp', rest = text;
	let mark = index(text, '://');
	if (mark >= 0) {
		scheme = lc(substr(text, 0, mark));
		rest = substr(text, mark + 3);
	}
	if (scheme == 'tls')
		return input_error(label + ': DoT (tls://) не поддерживается встроенным DNS xray-core; используйте https:// (DoH), tcp:// или udp://');
	if (!BOOTSTRAP_SCHEMES[scheme])
		return input_error(label + ': неизвестный протокол ' + scheme +
			'://; допустимы https, udp, tcp и local');

	if (index(rest, '#') >= 0)
		return input_error(label + ': хвост #имя не поддерживается встроенным DNS xray-core; укажите IPv4-адрес резолвера с поддержкой IP SAN (например https://1.1.1.1/dns-query)');

	let path = '';
	let slash = index(rest, '/');
	if (slash >= 0) {
		path = substr(rest, slash);
		rest = substr(rest, 0, slash);
	}
	if (path && (!match(path, /^[!-~]+$/) || match(path, /[[:cntrl:][:space:]<>"'\\]/)))
		return input_error(label + ': недопустимые символы в пути DoH. Используйте URL-кодирование');
	if (path == '/')
		path = '';
	if (path != '' && scheme != 'https')
		return input_error(label + ': путь есть только у https://, а здесь ' + scheme + '://');
	// xray-core требует явный путь для DoH (например /dns-query).
	if (scheme == 'https' && path == '')
		path = '/dns-query';

	let host = rest, port = 0;
	let colon = rindex(rest, ':');
	if (colon >= 0) {
		host = substr(rest, 0, colon);
		let port_text = substr(rest, colon + 1);
		if (!match(port_text, /^[0-9]+$/) || int(port_text) < 1 || int(port_text) > 65535)
			return input_error(label + ': порт должен быть от 1 до 65535');
		port = int(port_text);
	}
	if (index(host, ':') >= 0 || index(host, '[') >= 0)
		return input_error(label + ': IPv6-адрес не поддерживается — наружу Zarap ходит по IPv4');
	if (!valid_ipv4(host))
		return input_error(label + ': нужен IPv4-адрес, а не имя ' + (host || '—') +
			': резолвер, заданный именем, создаёт петлю резолва');

	return {
		ok: true,
		value: scheme + '://' + host + (port ? ':' + port : '') + path,
		scheme: scheme,
		host: host,
		port: port,
		path: path
	};
}

// Собирает объект DnsServerObject для xray-core из разобранного резолвера.
// local_mode=true использует +local-схемы (обход routing.rules напрямую); для
// обычного udp у xray нет udp+local, поэтому он получает tag и правило в direct.
function xray_dns_server(parsed, local_mode, tag, domains, strict) {
	let obj = {};
	if (parsed.scheme == 'local') {
		obj.address = 'localhost';
	}
	else if (parsed.scheme == 'https') {
		let proto = local_mode ? 'https+local://' : 'https://';
		obj.address = proto + parsed.host + (parsed.port ? ':' + parsed.port : '') + parsed.path;
	}
	else if (parsed.scheme == 'tcp') {
		let proto = local_mode ? 'tcp+local://' : 'tcp://';
		obj.address = proto + parsed.host + (parsed.port ? ':' + parsed.port : '');
	}
	else {
		obj.address = parsed.host;
		if (parsed.port)
			obj.port = parsed.port;
	}

	if (tag && (!local_mode || parsed.scheme == 'udp'))
		obj.tag = tag;
	if (length(domains || []))
		obj.domains = domains;
	if (strict) {
		obj.skipFallback = true;
		obj.finalQuery = true;
	}
	return obj;
}

function parse_bootstrap(value) {
	return parse_resolver(value, BOOTSTRAP_DEFAULT, true, 'Резолвер адреса сервера');
}

function parse_tunnel_dns(value) {
	return parse_resolver(value, TUNNEL_DEFAULT, false, 'Резолвер через подключение');
}

// Full-tunnel clients use DNS wire format over TLS. Dial a literal IP so
// certificate verification never needs a bootstrap DNS request.
function parse_full_tunnel_dns(value) {
	let text = lc(trim('' + (value || ''))) || CLIENT_DNS_DEFAULT;
	let parts = match(text, /^tls:\/\/([0-9.]+)(:[1-9][0-9]{0,4})?#([a-z0-9.-]+)$/);
	if (!parts || !valid_ipv4(parts[1]) || match(parts[1], /(^|\.)0[0-9]/))
		return input_error('DNS полного туннеля требует DoT с IPv4 и именем сертификата, например ' + CLIENT_DNS_DEFAULT);
	let port = parts[2] ? int(substr(parts[2], 1)) : 853;
	if (port > 65535)
		return input_error('Порт DoT должен быть от 1 до 65535');
	let name = parts[3];
	if (length(name) > 253 || index(name, '.') < 0 || !match(name, /[a-z]/))
		return input_error('После # укажите доменное имя из сертификата DoT');
	for (let label in split(name, '.'))
		if (!match(label, /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/))
			return input_error('Некорректное имя в сертификате DoT');
	return { ok: true, host: parts[1], port: port, name: name,
		value: 'tls://' + parts[1] + ':' + port + '#' + name };
}

function valid_target(target, tags) {
	return target == 'direct' || target == 'block' || !!tags[target];
}

// Each list is validated the same way: normalise every entry, refuse a repeat
// within the rule, and keep the order it was written in.
function validate_rule_list(raw, kind, normalize) {
	if (raw == null)
		raw = [];
	if (type(raw) != 'array')
		return { error: 'Список «' + kind + '» в правиле имеет неверный формат' };

	let seen = {}, values = [];
	for (let entry in raw) {
		let checked = normalize(entry);
		if (checked.error)
			return checked;
		if (seen[checked.value])
			return { error: 'Запись ' + checked.value + ' указана в правиле дважды' };
		seen[checked.value] = true;
		push(values, checked.value);
	}
	return { values: values };
}

function validate_rules(input, tags, declared) {
	if (declared == null)
		declared = {};
	if (input == null)
		input = [];
	if (type(input) != 'array')
		return input_error('Список правил имеет неверный формат');

	let result = [];
	for (let entry in input) {
		let target = trim('' + (entry?.target || ''));
		if (!valid_target(target, tags))
			return input_error('Правило ссылается на несуществующее подключение: ' + (target || '—'));

		let raw = entry?.clients;
		if (raw == null)
			raw = [];
		if (type(raw) != 'array')
			return input_error('Список устройств в правиле имеет неверный формат');

		let seen = {}, clients = [];
		for (let value in raw) {
			let mac = normalize_mac(value);
			if (!mac)
				return input_error('В правиле указан некорректный MAC-адрес');
			if (is_private_mac(mac))
				return input_error('Устройство ' + mac + ' использует приватный MAC. Отключите рандомизацию MAC для этой Wi-Fi-сети.');
			if (seen[mac])
				return input_error('Устройство ' + mac + ' указано в правиле дважды');
			seen[mac] = true;
			push(clients, mac);
		}

		let sets = validate_rule_list(entry?.rule_sets, 'наборы правил', function(value) {
			let ref = lc(trim('' + (value || '')));
			let tag = split(ref, ':')[0];
			if (!valid_ruleset_tag(tag) || !declared[tag])
				return { error: 'Правило ссылается на несуществующий набор правил: ' + (tag || '—') };
			if (!match(ref, /^rs_[0-9]+:[a-z0-9_!@.-]{1,64}$/))
				return { error: 'Укажите категорию источника ' + tag + ' в правиле' };
			return { value: ref };
		});
		if (sets.error)
			return input_error(sets.error);
		let domains = validate_rule_list(entry?.domains, 'домены', normalize_domain);
		if (domains.error)
			return input_error(domains.error);
		let ranges = validate_rule_list(entry?.ip_cidr, 'диапазоны адресов', normalize_cidr);
		if (ranges.error)
			return input_error(ranges.error);
		let ports = validate_rule_list(entry?.ports, 'порты', normalize_port);
		if (ports.error)
			return input_error(ports.error);

		let network = lc(trim('' + (entry?.network || '')));
		if (network != '' && network != 'tcp' && network != 'udp')
			return input_error('Протокол правила может быть только tcp или udp: ' + network);

		// A rule with no condition at all would match everything and duplicate
		// the remainder, which main.final already covers. Any one condition is
		// enough: a rule naming only a destination applies to the whole LAN,
		// and that is a legitimate thing to write.
		if (!length(clients) && !length(domains.values) && !length(ranges.values) &&
			!length(sets.values) && !length(ports.values) && network == '')
			return input_error('В правиле должно быть хотя бы одно условие: устройства, домен, набор правил, диапазон адресов, порт или протокол');
		push(result, {
			clients: clients,
			domains: domains.values,
			rule_sets: sets.values,
			ip_cidr: ranges.values,
			ports: ports.values,
			network: network,
			target: target
		});
	}
	return { ok: true, rules: result };
}

function outbound_json(outbound) {
	// Flat VLESS settings work on 26.11.9 and are required since 26.12.22.
	let settings = {
		address: outbound.server,
		port: outbound.server_port,
		id: outbound.uuid,
		encryption: 'none'
	};
	if (outbound.flow)
		settings.flow = outbound.flow;

	let reality = {
		serverName: outbound.server_name,
		fingerprint: outbound.fingerprint || 'chrome',
		publicKey: outbound.public_key
	};
	if (outbound.short_id)
		reality.shortId = outbound.short_id;

	let stream = {
		network: 'tcp',
		security: 'reality',
		realitySettings: reality
	};
	// UseIPv4 при ошибке bootstrap повторяет запрос через системный DNS.
	// ForceIPv4 оставляет выбор резолвера за dns.servers даже при NXDOMAIN.
	if (is_domain(outbound.server))
		stream.sockopt = { domainStrategy: 'ForceIPv4' };

	return {
		tag: outbound.tag,
		protocol: 'vless',
		settings: settings,
		streamSettings: stream
	};
}

// Домены, которые стоит резолвить через прокси, и выход для каждого. Только те,
// что правило отправляет в подключение: для `direct` резолв через туннель ничего
// не даёт, а для `block` соединение всё равно не состоится.
function dns_routes(rules) {
	let by_outbound = {}, sets_by_outbound = {}, order = [];
	for (let rule in rules) {
		if (rule.target == 'direct' || rule.target == 'block')
			continue;
		let domains = rule.domains || [], sets = rule.rule_sets || [];
		if (!length(domains) && !length(sets))
			continue;
		if (!by_outbound[rule.target]) {
			by_outbound[rule.target] = [];
			sets_by_outbound[rule.target] = [];
			push(order, rule.target);
		}
		for (let domain in domains)
			push(by_outbound[rule.target], domain);
		for (let tag in sets)
			push(sets_by_outbound[rule.target], tag);
	}
	return { by_outbound: by_outbound, sets_by_outbound: sets_by_outbound, order: order };
}

// Выходы, для которых есть ручные доменные правила (в порядке первого появления).
// Каждый такой выход получает свой локальный DNS-порт (5353 + idx) и dns-out с
// dialerProxy на этот выход, чтобы не-IP запросы (TXT/MX/SRV/HTTPS) шли строго
// через выбранное подключение без утечек, ложных NOERROR и подмены выхода.
function dns_domain_tags(rules) {
	let dns = dns_routes(rules), tags = [];
	for (let tag in dns.order)
		if (length(dns.by_outbound[tag]))
			push(tags, tag);
	return tags;
}

// Преобразование доменов Zarap в формат xray-core:
// - `youtube.com` -> `domain:youtube.com` (само имя и все поддомены);
// - `.googlevideo.com` -> `regexp:\.googlevideo\.com$` (только поддомены).
function xray_domains(domains) {
	let out = [];
	for (let domain in domains) {
		if (substr(domain, 0, 1) == '.')
			push(out, 'regexp:' + replace(domain, /\./g, '\\.') + '$');
		else
			push(out, 'domain:' + domain);
	}
	return out;
}

// Извлекает хост из https:// URL для bootstrap-резолва источника .dat при direct.
function url_hostname(url) {
	let rest = '' + (url || '');
	let mark = index(rest, '://');
	if (mark >= 0)
		rest = substr(rest, mark + 3);
	let slash = index(rest, '/');
	if (slash >= 0)
		rest = substr(rest, 0, slash);
	if (substr(rest, 0, 1) == '[')
		return '';
	let colon = rindex(rest, ':');
	if (colon >= 0)
		rest = substr(rest, 0, colon);
	return lc(trim(rest));
}

// Переводит общий интервал обновления списков (12h, 1d, 168h) в 5-польное
// cron-выражение для блока geodata в xray-core. Пустая строка отключает автообновление.
function geodata_cron(interval) {
	let iv = lc(trim('' + (interval || '')));
	if (!iv || iv == 'off')
		return '';
	let unit = substr(iv, length(iv) - 1);
	let num = int(substr(iv, 0, length(iv) - 1));
	if (num < 1)
		return '';
	let hours = unit == 'd' ? num * 24 : num;
	if (hours < 24)
		return '0 */' + hours + ' * * *';
	if (hours == 24)
		return '0 4 * * *';
	if (hours == 168)
		return '0 4 * * 0';
	let days = int(hours / 24);
	if (days > 31)
		days = 31;
	return '0 4 */' + days + ' * *';
}

// Детерминированное имя .dat-файла по URL источника (64-битный хэш FNV-1a).
// Привязка к URL, а не к переиспользуемому тегу rs_N, гарантирует, что новый
// список на том же теге никогда не получит кэш от прежнего URL, а прежний файл
// сохранится на диске до успешной проверки запуска для безопасного отката.
function asset_filename(url) {
	let s = '' + (url || '');
	let h1 = 0x811c9dc5, h2 = 0x050c5d1f;
	for (let i = 0; i < length(s); i++) {
		let c = ord(s, i);
		h1 = ((h1 ^ c) * 0x01000193) & 0xffffffff;
		h2 = ((h2 ^ (c + i)) * 0x01000193) & 0xffffffff;
	}
	return sprintf('dat_%08x%08x.dat', h1, h2);
}

// Одна загрузка на URL, отдельное выражение Xray на каждую пару источник/категория.
function ruleset_plan(rules, rulesets) {
	let used = {};
	for (let rule in (rules || [])) {
		for (let ref in (rule.rule_sets || [])) {
			let tag = split(ref, ':')[0];
			if (!used[tag])
				used[tag] = {};
			used[tag][ref] = true;
		}
	}
	let by_tag = {}, assets = [], files = {};
	for (let rs in (rulesets || [])) {
		if (!used[rs.tag])
			continue;
		let file = asset_filename(rs.url);
		if (!files[file]) {
			files[file] = true;
			push(assets, { url: rs.url, file: file });
		}
		for (let ref in keys(used[rs.tag])) {
			let category = split(ref, ':')[1];
			by_tag[ref] = {
				tag: rs.tag, kind: rs.kind, file: file, category: category,
				expr: 'ext:' + file + ':' + category
			};
		}
	}
	return { by_tag: by_tag, assets: assets };
}

// Одна секция rule становится группой соседних правил xray-core: домены
// (включая geosite-списки) и IP-диапазоны (включая geoip-списки) разносятся по
// разным элементам, потому что внутри одного правила xray соединяет поля через И.
function rule_jsons(rule, address_of, ruleset_map, skip_assets) {
	let sources = [];
	for (let mac in (rule.clients || [])) {
		let address = address_of[mac];
		if (address)
			push(sources, address + '/32');
	}

	let shared = { type: 'field', inboundTag: [INBOUND_TAG] };
	if (length(sources))
		shared.source = sources;
	if (rule.network)
		shared.network = rule.network;

	let port_parts = [];
	for (let port in (rule.ports || []))
		push(port_parts, replace('' + port, /:/g, '-'));
	if (length(port_parts))
		shared.port = join(',', port_parts);

	let domain_entries = xray_domains(rule.domains || []);
	let ip_entries = [];
	for (let cidr in (rule.ip_cidr || []))
		push(ip_entries, cidr);

	for (let tag in (rule.rule_sets || [])) {
		let rs = (ruleset_map || {})[tag];
		if (!rs)
			continue;
		if (skip_assets && skip_assets[rs.file])
			continue;
		if (rs.kind == 'geoip')
			push(ip_entries, rs.expr);
		else
			push(domain_entries, rs.expr);
	}

	let destinations = [];
	if (length(domain_entries))
		push(destinations, { domain: domain_entries });
	if (length(ip_entries))
		push(destinations, { ip: ip_entries });
	if (!length(destinations))
		push(destinations, {});

	let emitted = [];
	for (let destination in destinations) {
		let json = {};
		for (let key, value in shared)
			json[key] = value;
		for (let key, value in destination)
			json[key] = value;
		json.outboundTag = rule.target;
		push(emitted, json);
	}
	return emitted;
}

// True when a rule speaks about part of the traffic rather than all of it. Such
// a rule can never be the answer to "where does this device go", only to "where
// does some of it go".
function conditional_rule(rule) {
	return !!length(rule.domains || []) || !!length(rule.rule_sets || []) ||
		!!length(rule.ip_cidr || []) || !!length(rule.ports || []) ||
		!!(rule.network || '');
}

// An explicit whole-device rule owns that client's DNS. Earlier destination
// exceptions still govern connections, but must not select a shared resolver.
// The first unconditional rule wins even if it is direct or block.
function client_dns_plan(rules, address_of, include_missing) {
	let decided = {}, clients = [];
	for (let rule in rules) {
		if (conditional_rule(rule))
			continue;
		for (let mac in (rule.clients || [])) {
			if (decided[mac])
				continue;
			decided[mac] = true;
			if (rule.target != 'direct' && rule.target != 'block' && (include_missing || address_of[mac]))
				push(clients, { mac: mac, ip: address_of[mac], target: rule.target });
		}
	}
	return clients;
}

function xray_config(outbounds, rules, final, address_of, rulesets, ruleset_detour, bootstrap, resolve_all, tunnel_dns, skip_assets, ruleset_interval, full_tunnel_dns) {
	let emitted = [], route_rules = [];
	let wants_direct = false, wants_block = false;

	for (let outbound in outbounds)
		push(emitted, outbound_json(outbound));

	let plan = ruleset_plan(rules, rulesets);
	let detour = trim('' + (ruleset_detour || 'direct'));
	let parsed_bootstrap = parse_bootstrap(bootstrap);
	let parsed_tunnel = parse_tunnel_dns(tunnel_dns);

	// Доменные списки и имена, уезжающие в туннель: для каждого подключения
	// свой DNS-сервер с индивидуальным tag и правилом маршрутизации в этот outbound.
	let dns = dns_routes(rules);
	let domain_tags = dns_domain_tags(rules);
	let tunnel_dns_domains = {}, tunnel_dns_order = [];
	for (let tag in dns.order) {
		let list = xray_domains(dns.by_outbound[tag]);
		if (resolve_all) {
			for (let rstag in dns.sets_by_outbound[tag]) {
				let rs = plan.by_tag[rstag];
				if (rs && rs.kind == 'geosite' && !(skip_assets && skip_assets[rs.file]))
					push(list, rs.expr);
			}
		}
		if (length(list)) {
			tunnel_dns_domains[tag] = list;
			push(tunnel_dns_order, tag);
		}
	}

	let listens_dns = !!(resolve_all || length(tunnel_dns_order));

	let cron = geodata_cron(ruleset_interval);
	let auto_assets = [];
	if (cron) {
		for (let asset in plan.assets)
			if (!(skip_assets && skip_assets[asset.file]))
				push(auto_assets, asset);
	}

	// Собственные имена роутера: домены серверов из ссылок и хост источника
	// автообновляемых .dat-файлов, если они скачиваются напрямую.
	let server_domains = [], seen_server = {};
	for (let outbound in outbounds) {
		if (is_domain(outbound.server) && !seen_server[outbound.server]) {
			seen_server[outbound.server] = true;
			push(server_domains, 'full:' + outbound.server);
		}
	}
	if (length(auto_assets) && detour == 'direct') {
		for (let asset in auto_assets) {
			let host = url_hostname(asset.url);
			if (is_domain(host) && !seen_server[host]) {
				seen_server[host] = true;
				push(server_domains, 'full:' + host);
			}
		}
	}

	let wants_bootstrap = !!(length(server_domains) || resolve_all);
	let uses_udp_bootstrap = wants_bootstrap && parsed_bootstrap.scheme == 'udp';
	if (uses_udp_bootstrap)
		wants_direct = true;
	if (length(auto_assets) && detour == 'direct')
		wants_direct = true;

	// Локальные DNS-слушатели: основной на 5353 (zarap-dns -> dns-out) и по
	// дополнительному на 5354+ для каждого второго и последующего outbound с
	// ручными доменами, чтобы не-IP запросы (TXT/MX/SRV/HTTPS) шли строго через
	// нужный выход внутри туннеля и никогда не превращали DoH в открытый UDP/53.
	let dns_listeners = [];
	if (listens_dns) {
		let primary_proxy = length(domain_tags)
			? domain_tags[0]
			: (length(tunnel_dns_order) ? tunnel_dns_order[0]
				: (length(outbounds) ? outbounds[0].tag : ''));
		push(dns_listeners, {
			inbound_tag: DNS_TAG,
			outbound_tag: DNS_OUT_TAG,
			port: DNS_PORT,
			proxy_tag: primary_proxy
		});
		for (let i = 1; i < length(domain_tags); i++) {
			let tag = domain_tags[i];
			push(dns_listeners, {
				inbound_tag: DNS_TAG + '-' + tag,
				outbound_tag: DNS_OUT_TAG + '-' + tag,
				port: DNS_PORT + i,
				proxy_tag: tag
			});
		}
	}

	// Внутренние правила DNS стоят в самом начале routing.rules, до трафика
	// с zarap-tproxy: иначе DNS-запросы попали бы под клиентские правила или
	// дефолтный первый outbound.
	for (let listener in dns_listeners)
		push(route_rules, { type: 'field', inboundTag: [listener.inbound_tag], outboundTag: listener.outbound_tag });
	if (uses_udp_bootstrap)
		push(route_rules, { type: 'field', inboundTag: [BOOTSTRAP_TAG], outboundTag: 'direct' });
	for (let tag in tunnel_dns_order)
		push(route_rules, { type: 'field', inboundTag: ['dns_' + tag], outboundTag: tag });

	// Keep the original client address. Never hijack A/AAAA into the shared
	// DNS module: its cache, domain rules and bootstrap have no client identity.
	let client_dns = client_dns_plan(rules, address_of || {});
	let dot = parse_full_tunnel_dns(full_tunnel_dns);
	let groups = {};
	for (let client in client_dns) {
		if (!groups[client.target])
			groups[client.target] = [];
		push(groups[client.target], client.ip + '/32');
	}
	for (let tag, sources in groups) {
		let id = CLIENT_DNS_TAG + '-' + tag;
		push(route_rules, { type: 'field', inboundTag: [CLIENT_DNS_TAG], source: sources, outboundTag: id });
		// "direct" forwards the original DNS frame for every query type.
		// Xray dials through this client's VLESS first, then negotiates
		// TLS with the resolver. No shared DNS module or plaintext fallback.
		push(emitted, {
			tag: id, protocol: 'dns',
			settings: {
				rewriteNetwork: 'tcp', rewriteAddress: dot.host, rewritePort: dot.port,
				rules: [ { action: 'direct' } ]
			},
			streamSettings: {
				network: 'tcp', security: 'tls', sockopt: { dialerProxy: tag },
				tlsSettings: { serverName: dot.name, alpn: ['dot'], fingerprint: 'hellogolang' }
			}
		});
	}
	if (length(client_dns)) {
		// During reload, a new lease may reach an old Xray instance.
		push(route_rules, { type: 'field', inboundTag: [CLIENT_DNS_TAG], outboundTag: 'block' });
		wants_block = true;
	}

	let wants_sniff = false;
	for (let rule in rules) {
		if (length(rule.domains || []))
			wants_sniff = true;
		for (let rstag in (rule.rule_sets || [])) {
			let rs = plan.by_tag[rstag];
			if (rs && rs.kind == 'geosite')
				wants_sniff = true;
		}
		for (let json in rule_jsons(rule, address_of || {}, plan.by_tag, skip_assets))
			push(route_rules, json);
		if (rule.target == 'direct')
			wants_direct = true;
		if (rule.target == 'block')
			wants_block = true;
	}

	// У xray-core нет поля routing.final: без совпадения трафик уходит в первый
	// элемент outbounds[]. Замыкающее правило по zarap-tproxy выражает final
	// явно и не зависит от порядка outbounds.
	push(route_rules, { type: 'field', inboundTag: [INBOUND_TAG], outboundTag: final });
	if (final == 'direct')
		wants_direct = true;
	if (final == 'block')
		wants_block = true;

	if (wants_direct)
		push(emitted, { tag: 'direct', protocol: 'freedom' });
	if (wants_block)
		push(emitted, { tag: 'block', protocol: 'blackhole', settings: { response: { type: 'none' } } });

	// Только общий DNS от dnsmasq использует встроенный резолвер для A/AAAA.
	for (let listener in dns_listeners) {
		let dns_out = {
			tag: listener.outbound_tag,
			protocol: 'dns',
			settings: {
				rewriteNetwork: parsed_tunnel.scheme == 'udp' ? 'udp' : 'tcp',
				rewriteAddress: parsed_tunnel.host || DNS_UPSTREAM,
				rewritePort: parsed_tunnel.scheme == 'https' ? 53 : (parsed_tunnel.port || 53),
				rules: [
					{ action: 'hijack', qType: '1,28' },
					{ action: 'direct' }
				]
			}
		};
		if (listener.proxy_tag)
			dns_out.streamSettings = { sockopt: { dialerProxy: listener.proxy_tag } };
		push(emitted, dns_out);
	}

	let tproxy = {
		tag: INBOUND_TAG,
		listen: '0.0.0.0',
		port: CAPTURE_PORT,
		protocol: 'dokodemo-door',
		settings: { network: 'tcp,udp', followRedirect: true },
		streamSettings: { sockopt: { tproxy: 'tproxy' } }
	};
	if (wants_sniff)
		tproxy.sniffing = { enabled: true, destOverride: ['http', 'tls', 'quic'], routeOnly: true };

	let inbounds = [tproxy];
	if (length(client_dns))
		push(inbounds, {
			tag: CLIENT_DNS_TAG,
			listen: '0.0.0.0',
			port: CLIENT_DNS_PORT,
			protocol: 'dokodemo-door',
			settings: { address: dot.host, port: dot.port, network: 'tcp,udp' }
		});
	for (let listener in dns_listeners) {
		push(inbounds, {
			tag: listener.inbound_tag,
			listen: '127.0.0.1',
			port: listener.port,
			protocol: 'dokodemo-door',
			settings: { address: DNS_UPSTREAM, port: 53, network: 'tcp,udp' }
		});
	}

	let config = {
		log: { loglevel: 'warning' },
		inbounds: inbounds,
		outbounds: emitted,
		routing: {
			domainStrategy: 'AsIs',
			rules: route_rules
		}
	};

	// Построение dns.servers без петель и утечек:
	// 1. Первым — bootstrap для доменов самих серверов (skipFallback + finalQuery),
	//    чтобы адрес VLESS-сервера никогда не попал в туннельный DNS.
	// 2. Далее — по одному туннельному серверу на каждый outbound с доменами:
	//    при resolve_all=1 все туннельные помечены skipFallback + finalQuery, а
	//    единственным fallback остаётся bootstrap в конце;
	//    при resolve_all=0 первый туннельный одновременно служит единственным
	//    fallback, остальные туннельные (и bootstrap-щит) помечены skipFallback + finalQuery.
	let dns_servers = [];
	if (length(tunnel_dns_order)) {
		if (length(server_domains))
			push(dns_servers, xray_dns_server(parsed_bootstrap, true, BOOTSTRAP_TAG, server_domains, true));
		if (resolve_all) {
			for (let tag in tunnel_dns_order)
				push(dns_servers, xray_dns_server(parsed_tunnel, false, 'dns_' + tag, tunnel_dns_domains[tag], true));
			push(dns_servers, xray_dns_server(parsed_bootstrap, true, BOOTSTRAP_TAG, [], false));
		}
		else {
			for (let i = 0; i < length(tunnel_dns_order); i++) {
				let tag = tunnel_dns_order[i];
				push(dns_servers, xray_dns_server(parsed_tunnel, false, 'dns_' + tag, tunnel_dns_domains[tag], i > 0));
			}
		}
	}
	else if (wants_bootstrap) {
		push(dns_servers, xray_dns_server(parsed_bootstrap, true, BOOTSTRAP_TAG, [], false));
	}

	if (length(dns_servers)) {
		config.dns = {
			queryStrategy: 'UseIPv4',
			disableFallbackIfMatch: true,
			servers: dns_servers
		};
	}

	if (length(auto_assets) && cron) {
		config.geodata = {
			cron: cron,
			outbound: detour != 'direct' ? detour : 'direct',
			assets: auto_assets
		};
	}

	return config;
}

function network_v4(address, mask) {
	if (!valid_ipv4(address) || mask < 0 || mask > 32)
		return null;

	let source = split(address, '.'), output = [], left = mask;
	for (let octet in source) {
		let bits = left >= 8 ? 8 : (left > 0 ? left : 0);
		let netmask = bits == 0 ? 0 : (256 - (1 << (8 - bits)));
		push(output, int(octet) & netmask);
		left -= bits;
	}
	return join('.', output) + '/' + mask;
}

// True when a CIDR already falls inside one of the entries. The LAN discovered
// over ubus is normally inside the RFC1918 ranges listed below, and an interval
// set rejects overlapping elements. auto-merge would absorb them, but a set
// created before that flag was added keeps its old definition through every
// reload, so the overlap has to be avoided rather than merged away.
function v4_covered(cidr, entries) {
	let parts = split(cidr, '/');
	let mask = length(parts) > 1 ? int(parts[1]) : 32;
	for (let entry in entries) {
		let entry_parts = split(entry, '/');
		let entry_mask = length(entry_parts) > 1 ? int(entry_parts[1]) : 32;
		if (entry_mask <= mask &&
			network_v4(parts[0], entry_mask) != null &&
			network_v4(parts[0], entry_mask) == network_v4(entry_parts[0], entry_mask))
			return true;
	}
	return false;
}

function direct_networks() {
	let v4 = [
		'0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
		'169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
		'224.0.0.0/4', '255.255.255.255'
	];
	let v6 = ['::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8'];
	let ubus = connect();

	if (ubus) {
		let lan = ubus.call('network.interface.lan', 'status') || {};
		for (let item in (lan['ipv4-address'] || [])) {
			let cidr = network_v4(item?.address || '', int(item?.mask));
			if (cidr && !v4_covered(cidr, v4))
				push(v4, cidr);
		}
		// Only a global unicast prefix adds anything: unique-local, link-local
		// and multicast are already covered by fc00::/7, fe80::/10 and ff00::/8,
		// and repeating them would overlap.
		for (let item in (lan['ipv6-prefix'] || []))
			if (match(item?.address || '', /^[23][0-9A-Fa-f]*:[0-9A-Fa-f:]*$/) &&
				int(item?.mask) >= 0 && int(item?.mask) <= 128)
				push(v6, item.address + '/' + int(item.mask));
		ubus.disconnect();
	}

	return { v4: v4, v6: v6 };
}

function nft_set(name, type_name, flags, elements) {
	let text = 'set ' + name + ' {\n\ttype ' + type_name + '\n';
	if (flags) {
		text += '\tflags ' + flags + '\n';
		// The LAN prefixes discovered at runtime normally sit inside the static
		// RFC1918 and fc00::/7 entries, and an interval set rejects overlapping
		// elements outright. Have nftables merge them instead of failing.
		if (index(flags, 'interval') >= 0)
			text += '\tauto-merge\n';
	}
	if (length(elements))
		text += '\telements = { ' + join(', ', elements) + ' }\n';
	return text + '}\n\n';
}

// The device the LAN is bridged onto. Read on every generation rather than
// baked in: a redirect rule without an interface condition would capture
// traffic arriving from the WAN too, so an unanswered ubus has to fail the
// apply instead of producing an unrestricted rule.
function lan_device() {
	let ubus = connect();
	if (!ubus)
		return '';
	let lan = ubus.call('network.interface.lan', 'status') || {};
	ubus.disconnect();
	let device = trim('' + (lan.l3_device || lan.device || ''));
	return match(device, /^[A-Za-z0-9._-]+$/) ? device : '';
}

// Two different jobs, two different sources. The redirect captures everything
// arriving from the LAN and knows nothing about devices. The kill switch holds
// only the devices named in a rule, and holds them whether or not the proxy is
// running — releasing one means deleting its rule.
//
// The redirect itself is the part tied to the master switch: pointing traffic
// at a port nothing listens on would swallow it silently, so switching Zarap
// off drops the rule and the LAN forwards normally again.
function nft_config(guarded, lan, proxying, client_dns) {
	let guarded_ips = [], guarded_macs_list = [], guarded_pairs = [];
	for (let client in guarded) {
		push(guarded_ips, client.ip);
		push(guarded_macs_list, client.mac);
		push(guarded_pairs, client.ip + ' . ' + client.mac);
	}
	let direct = direct_networks();
	let text = '# Generated by Zarap. Manual changes will be overwritten.\n';

	text += nft_set('zarap_guarded_v4', 'ipv4_addr', '', guarded_ips);
	text += nft_set('zarap_direct_v4', 'ipv4_addr', 'interval', direct.v4);
	text += nft_set('zarap_direct_v6', 'ipv6_addr', 'interval', direct.v6);
	// Bypass TProxy at mangle, redirect at dstnat, check the result after
	// dstnat. NAT priorities order NAT rules, not the kernel's DNAT hook.
	// Anonymous sets are replaced with the chain on every fw4 reload.
	let from_lan = 'iifname "' + lan + '" ';
	let dns = 'meta l4proto { tcp, udp } th dport 53 ';
	let pairs = [], ips = [], macs = [];
	for (let client in (client_dns || [])) {
		push(pairs, client.ip + ' . ' + client.mac);
		push(ips, client.ip);
		push(macs, client.mac);
	}
	let matched = from_lan + 'ip saddr . ether saddr { ' + join(', ', pairs) + ' } ';
	if (proxying && length(pairs)) {
		text += 'chain zarap_dns_redirect {\n';
		text += '\ttype nat hook prerouting priority dstnat - 5; policy accept;\n';
		text += '\t' + matched + dns + 'redirect to :' + CLIENT_DNS_PORT + '\n';
		text += '}\n\nchain zarap_dns_guard {\n';
		text += '\ttype filter hook prerouting priority dstnat + 5; policy accept;\n';
		// In particular, existing non-DNAT conntrack entries skip nat chains.
		text += '\t' + matched + dns + 'drop\n';
		text += '}\n\n';
	}
	// Xray only sees IPv4 sources. Match both sides of each reservation
	// before capture, even for conditional rules and with the proxy off.
	if (length(guarded)) {
		text += 'chain zarap_lease_guard {\n';
		text += '\tip saddr . ether saddr { ' + join(', ', guarded_pairs) + ' } return\n';
		text += '\tether saddr { ' + join(', ', guarded_macs_list) + ' } drop\n';
		text += '\tip saddr { ' + join(', ', guarded_ips) + ' } drop\n';
		text += '}\n\n';
	}
	text += 'chain zarap_prerouting {\n';
	text += '\ttype filter hook prerouting priority mangle; policy accept;\n';
	if (length(pairs)) {
		if (proxying)
			text += '\t' + matched + dns + 'return\n';
		// Reject mismatched leases and proxy-off DNS before the LAN bypass.
		// The MAC guard also catches IPv6/link-local DNS.
		text += '\t' + from_lan + 'ether saddr { ' + join(', ', macs) + ' } ' + dns + 'drop\n';
		text += '\t' + from_lan + 'ip saddr { ' + join(', ', ips) + ' } ' + dns + 'drop\n';
	}
	// Keeps the router itself, traffic between LAN subnets, multicast and
	// broadcast out of the capture. Without it dnsmasq's own port goes to TProxy.
	text += '\tiifname "' + lan + '" ip daddr @zarap_direct_v4 return\n';
	if (length(guarded))
		text += '\t' + from_lan + 'meta nfproto ipv4 jump zarap_lease_guard\n';
	if (proxying)
		text += '\tiifname "' + lan + '" meta l4proto { tcp, udp } meta mark set ' + MARK + ' tproxy ip to 127.0.0.1:' + CAPTURE_PORT + ' accept\n';
	text += '}\n\n';
	text += 'chain zarap_killswitch_forward {\n';
	text += '\ttype filter hook forward priority filter + 10; policy accept;\n';
	text += '\tip saddr @zarap_guarded_v4 ip daddr @zarap_direct_v4 return\n';
	text += '\tip saddr @zarap_guarded_v4 reject\n';
	// IPv6 is not proxied, and it is not handed out to the LAN either, so there
	// is no device to single out here: the whole LAN is barred from routing it.
	// That also covers an address someone configured by hand.
	text += '\tiifname "' + lan + '" ether type ip6 ip6 daddr @zarap_direct_v6 return\n';
	text += '\tiifname "' + lan + '" ether type ip6 reject\n';
	text += '}\n\n';
	text += 'chain zarap_protect_tproxy {\n';
	text += '\ttype filter hook input priority filter - 10; policy accept;\n';
	if (length(pairs)) {
		let socket = 'meta l4proto { tcp, udp } th dport ' + CLIENT_DNS_PORT + ' ';
		if (proxying)
			text += '\t' + matched + socket + 'ct status dnat ct original proto-dst 53 return\n';
		text += '\t' + socket + 'meta mark != ' + MARK + ' drop\n';
	}
	text += '\tmeta l4proto { tcp, udp } th dport ' + CAPTURE_PORT + ' meta mark != ' + MARK + ' drop\n';
	text += '}\n';
	return text;
}

function static_leases() {
	let uci = cursor(), by_mac = {}, by_ip = {};
	uci.load('dhcp');
	uci.foreach('dhcp', 'host', function(section) {
		let raw_mac = type(section.mac) == 'array' ? section.mac[0] : section.mac;
		let mac = normalize_mac(raw_mac);
		let ip = section.ip || '';
		if (!mac || !valid_ipv4(ip))
			return;
		let lease = {
			section: section['.name'], mac: mac, ip: ip,
			name: section.name || '', managed: section.zarap_managed == '1'
		};
		by_mac[mac] = lease;
		by_ip[ip] = lease;
	});
	return { by_mac: by_mac, by_ip: by_ip };
}

function current_dhcp_leases() {
	let by_mac = {};
	for (let line in split(readfile('/tmp/dhcp.leases') || '', '\n')) {
		let fields = split(trim(line), /[ \t]+/);
		if (length(fields) < 4)
			continue;
		let mac = normalize_mac(fields[1]);
		if (!mac || !valid_ipv4(fields[2]))
			continue;
		by_mac[mac] = {
			mac: mac,
			ip: fields[2],
			name: fields[3] == '*' ? '' : fields[3]
		};
	}
	return by_mac;
}

function ipv4_in_lan(ip) {
	let ubus = connect();
	if (!ubus)
		return false;
	let lan = ubus.call('network.interface.lan', 'status') || {};
	ubus.disconnect();
	for (let item in (lan['ipv4-address'] || [])) {
		let mask = int(item?.mask);
		if (network_v4(ip, mask) == network_v4(item?.address || '', mask))
			return true;
	}
	return false;
}

// ucode strings use byte offsets. Check UTF-8 directly so that the locale
// and the system regexp library cannot change which letters are accepted.
function valid_client_name(name) {
	if (length(name) > 63)
		return false;
	for (let i = 0; i < length(name); i++) {
		let c = ord(name, i);
		if ((c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) ||
		    (c >= 0x30 && c <= 0x39) || c == 0x20 || c == 0x2d || c == 0x2e || c == 0x5f)
			continue;
		if (++i >= length(name))
			return false;
		let next = ord(name, i);
		if (c == 0xd0 && (next == 0x81 || (next >= 0x90 && next <= 0xbf))) // Ё, А–п
			continue;
		if (c == 0xd1 && (next == 0x91 || (next >= 0x80 && next <= 0x8f))) // ё, р–я
			continue;
		return false;
	}
	return true;
}

// A lease Zarap created is Zarap's to edit: the name and the address shown on
// the page are the ones that end up in it, so renaming a device or moving it to
// another address is an ordinary apply. A reservation somebody else wrote is
// adopted instead — its address becomes the device's and its section is left
// exactly as it is, because Zarap does not own it.
function resolve_static_leases(clients) {
	let leases = static_leases(), dynamic = current_dhcp_leases(), result = [];
	let held_by = {};
	for (let mac, lease in dynamic)
		held_by[lease.ip] = mac;
	for (let client in clients) {
		let existing = leases.by_mac[client.mac];
		// An address suggested during import may have been leased since the preview.
		let address = existing && !existing.managed ? existing.ip : client.ip;
		if (held_by[address] && held_by[address] != client.mac)
			return input_error('IPv4-адрес ' + address + ' уже выдан по DHCP устройству ' + held_by[address]);
		if (existing && !existing.managed) {
			push(result, {
				mac: client.mac, ip: existing.ip,
				name: existing.name,
				has_static_lease: true, foreign_lease: true
			});
			continue;
		}
		// Only names written by Zarap must follow its naming rules. Ownership
		// is determined from UCI, never from a flag supplied by the browser.
		if (!valid_client_name(client.name))
			return input_error('Имя устройства ' + client.mac + ' содержит недопустимые символы или длиннее 63 байт');
		let conflict = leases.by_ip[client.ip];
		if (conflict && conflict.mac != client.mac)
			return input_error('IPv4-адрес ' + client.ip + ' уже закреплён за ' + conflict.mac);
		if (!ipv4_in_lan(client.ip))
			return input_error('IPv4-адрес ' + client.ip + ' не входит в LAN-подсеть');
		// Whatever the device is holding right now, from its current lease or
		// from the one pinned so far. A new address only reaches it on the next
		// DHCP exchange, so say so rather than let it look applied.
		let held = dynamic[client.mac]?.ip || existing?.ip || '';
		let record = {
			mac: client.mac, ip: client.ip, name: client.name,
			has_static_lease: !!existing, foreign_lease: false,
			reconnect_required: !!held && held != client.ip
		};
		// Rewrite the section that is already there rather than the canonical
		// name: a managed lease renamed by hand would otherwise survive the
		// sweep, and dnsmasq would get two reservations for one MAC.
		if (existing)
			record.section = existing.section;
		push(result, record);
	}
	return { ok: true, clients: result };
}

// uci hands a single-element list back as a bare string, so every list option
// has to be read through this.
function uci_list(value) {
	if (type(value) == 'array')
		return value;
	return value ? [value] : [];
}

// Адрес DNS-слушателя Xray для dnsmasq.
const DNS_FORWARD = '127.0.0.1#' + DNS_PORT;

// Имя секции dnsmasq: она анонимная, и адресоваться к ней надо тем именем,
// которое uci ей дал.
function dnsmasq_section(uci) {
	let found = null;
	uci.foreach('dhcp', 'dnsmasq', function(section) {
		if (found == null)
			found = section['.name'];
	});
	return found;
}

// Ключи dnsmasq, которые режим «резолвить всё через подключение» забирает себе.
// Их прежние значения ложатся в zarap.main.saved_dns_* — один раз, до первой
// подмены, чтобы повторное применение не запомнило уже наше.
const DNS_TAKEOVER = ['server', 'noresolv', 'cachesize'];

// Отключаем кэш dnsmasq, чтобы после смены резолвера не отдавать старые ответы.
function dnsmasq_take_over(uci, section, extra_servers) {
	// libuci удаляет опцию при записи ''. Один флаг отмечает весь снимок,
	// отсутствие отдельного saved_dns_* означает, что ключа изначально не было.
	if (uci.get('zarap', 'main', 'dns_taken') != '1') {
		for (let key in DNS_TAKEOVER) {
			let previous = uci.get('dhcp', section, key);
			if (previous == null)
				uci.delete('zarap', 'main', 'saved_dns_' + key);
			else
				uci.set('zarap', 'main', 'saved_dns_' + key, previous);
		}
		uci.set('zarap', 'main', 'dns_taken', '1');
	}

	let servers = [DNS_FORWARD];
	for (let entry in (extra_servers || []))
		push(servers, entry);
	uci.set('dhcp', section, 'server', servers);
	uci.set('dhcp', section, 'noresolv', '1');
	uci.set('dhcp', section, 'cachesize', '0');
}

// Вернуть запомненное. Вызывается и при выключении Zarap, и при удалении
// пакета: домашний DNS обязан работать так же, как до нас, а не так, как нам
// было удобно.
function dnsmasq_hand_back(uci, section) {
	if (uci.get('zarap', 'main', 'dns_taken') != '1')
		return;
	for (let key in DNS_TAKEOVER) {
		let saved = uci.get('zarap', 'main', 'saved_dns_' + key);
		if (saved == null || saved == '' || (type(saved) == 'array' && !length(saved)))
			uci.delete('dhcp', section, key);
		else
			uci.set('dhcp', section, key, saved);
		uci.delete('zarap', 'main', 'saved_dns_' + key);
	}
	uci.delete('zarap', 'main', 'dns_taken');
}

function dns_forward_entries(rules, domain_tags) {
	let dns = dns_routes(rules);
	let entries = [], seen = {};
	for (let i = 0; i < length(domain_tags); i++) {
		let tag = domain_tags[i];
		let forward = '127.0.0.1#' + (DNS_PORT + i);
		for (let domain in dns.by_outbound[tag]) {
			// dnsmasq сопоставляет по суффиксу, поэтому ведущая точка ему не
			// нужна: /example.com/ покрывает и имя, и поддомены.
			let name = substr(domain, 0, 1) == '.' ? substr(domain, 1) : domain;
			if (seen[name])
				continue;
			seen[name] = true;
			push(entries, '/' + name + '/' + forward);
		}
	}
	return entries;
}

function configure_dnsmasq(uci, rules, enabled, resolve_all) {
	let section = dnsmasq_section(uci);
	if (!section)
		return;

	let domain_tags = enabled ? dns_domain_tags(rules) : [];
	let forwarded = enabled ? dns_forward_entries(rules, domain_tags) : [];
	if (enabled && resolve_all) {
		// Список наших записей относится к снимку. Он понадобится при возврате DNS.
		dnsmasq_take_over(uci, section, length(domain_tags) > 1 ? forwarded : []);
		return;
	}
	dnsmasq_hand_back(uci, section);

	let owned = {}, kept = [], existing = {}, added = [];
	for (let entry in uci_list(uci.get('zarap', 'main', 'managed_dns_servers')))
		owned[entry] = true;
	for (let entry in uci_list(uci.get('dhcp', section, 'server'))) {
		if (owned[entry])
			continue;
		push(kept, entry);
		existing[entry] = true;
	}

	// Не присваиваем себе чужую запись, даже если домен и порт совпадают.
	for (let entry in forwarded) {
		if (existing[entry])
			continue;
		push(kept, entry);
		push(added, entry);
	}

	if (length(kept))
		uci.set('dhcp', section, 'server', kept);
	else
		uci.delete('dhcp', section, 'server');

	if (length(added))
		uci.set('zarap', 'main', 'managed_dns_servers', added);
	else
		uci.delete('zarap', 'main', 'managed_dns_servers');
}

function configure_uci(uci, outbounds, rules, final, enabled, clients, rulesets, ruleset_detour, ruleset_interval, bootstrap, resolve_all, tunnel_dns, full_tunnel_dns) {
	uci.load('zarap');
	uci.set('zarap', 'main', 'zarap');
	uci.set('zarap', 'main', 'final', final);
	uci.set('zarap', 'main', 'ruleset_detour', ruleset_detour || 'direct');
	uci.set('zarap', 'main', 'ruleset_interval', ruleset_interval || 'off');
	uci.set('zarap', 'main', 'bootstrap_dns', bootstrap || BOOTSTRAP_DEFAULT);
	uci.set('zarap', 'main', 'tunnel_dns', tunnel_dns || TUNNEL_DEFAULT);
	uci.set('zarap', 'main', 'full_tunnel_dns', full_tunnel_dns || CLIENT_DNS_DEFAULT);

	// The whole set is rewritten on every apply, which is also what makes the
	// order of the rule sections the order of the rules.
	let stale = [];
	for (let kind in ['outbound', 'rule', 'ruleset'])
		uci.foreach('zarap', kind, function(section) { push(stale, section['.name']); });
	for (let section in stale)
		uci.delete('zarap', section);

	for (let outbound in outbounds) {
		uci.set('zarap', outbound.tag, 'outbound');
		uci.set('zarap', outbound.tag, 'label', outbound.label);
		uci.set('zarap', outbound.tag, 'type', 'vless');
		for (let key in ['server', 'server_port', 'uuid', 'flow', 'server_name',
		                 'public_key', 'short_id', 'fingerprint'])
			uci.set('zarap', outbound.tag, key, '' + outbound[key]);
	}
	for (let ruleset in rulesets) {
		uci.set('zarap', ruleset.tag, 'ruleset');
		for (let key in ['label', 'url', 'kind'])
			uci.set('zarap', ruleset.tag, key, '' + ruleset[key]);
	}
	for (let rule in rules) {
		let section = uci.add('zarap', 'rule');
		// An empty list is deleted rather than written: uci keeps an empty
		// option as an empty string, which would read back as one blank entry.
		for (let key, values in { client: rule.clients, domain: rule.domains,
		                          rule_set: rule.rule_sets,
		                          ip_cidr: rule.ip_cidr, port: rule.ports })
			if (length(values || []))
				uci.set('zarap', section, key, values);
		if (rule.network)
			uci.set('zarap', section, 'network', rule.network);
		uci.set('zarap', section, 'target', rule.target);
	}
	uci.load('dhcp');

	// Zarap marks the static leases it creates with zarap_managed. Nothing ever
	// removed them, so a device kept its pinned address after its rule was gone
	// and there was no way to release it from the interface. Drop the marked
	// leases whose device is no longer named by any rule; the ones still named
	// stay, because resolve_static_leases has already recognised them.
	let selected = {};
	for (let client in clients)
		selected[client.mac] = true;
	let stale_leases = [];
	uci.foreach('dhcp', 'host', function(section) {
		let raw_mac = type(section.mac) == 'array' ? section.mac[0] : section.mac;
		if (section.zarap_managed == '1' && !selected[normalize_mac(raw_mac)])
			push(stale_leases, section['.name']);
	});
	for (let section in stale_leases)
		uci.delete('dhcp', section);

	for (let client in clients) {
		// Only the reservation somebody else wrote is left alone. Zarap's own is
		// rewritten on every apply, which is what makes a name or an address
		// edited on the page actually take.
		if (client.foreign_lease)
			continue;
		let section = client.section || ('zarap_' + lc(replace(client.mac, /:/g, '')));
		uci.set('dhcp', section, 'host');
		uci.set('dhcp', section, 'name', client.name);
		uci.set('dhcp', section, 'mac', client.mac);
		uci.set('dhcp', section, 'ip', client.ip);
		uci.set('dhcp', section, 'zarap_managed', '1');
	}

	// The capture is IPv4 only, so an advertised IPv6 would be a path around
	// xray-core for the whole LAN. Not handing it out beats rejecting it packet
	// by packet: a device that never gets a global address never tries to use
	// one, instead of falling back to IPv4 on every connection.
	//
	// This holds whether or not Zarap is enabled, to match the blanket IPv6
	// reject in the kill switch chain — restoring advertisement while that rule
	// stands would hand out addresses that cannot work.
	if (uci.get('dhcp', 'lan') != null) {
		// libuci удаляет пустые строки. Отсутствие ключа тоже часть снимка.
		let taken = uci.get('zarap', 'main', 'ipv6_taken') == '1';
		for (let key in ['ra', 'dhcpv6', 'ndp']) {
			if (!taken) {
				let previous = uci.get('dhcp', 'lan', key);
				if (previous != null)
					uci.set('zarap', 'main', 'saved_' + key, previous);
			}
			uci.set('dhcp', 'lan', key, 'disabled');
		}
		uci.set('zarap', 'main', 'ipv6_taken', '1');
	}
	configure_dnsmasq(uci, rules, enabled, resolve_all);
	uci.set('zarap', 'main', 'enabled', enabled ? '1' : '0');
	uci.set('zarap', 'main', 'resolve_all', resolve_all ? '1' : '0');

	uci.load('xray');
	uci.set('xray', 'enabled', 'xray');
	uci.set('xray', 'enabled', 'enabled', enabled ? '1' : '0');
	uci.set('xray', 'config', 'xray');
	uci.delete('xray', 'config', 'confdir');
	uci.set('xray', 'config', 'conffiles', [CONFIG]);
	uci.set('xray', 'config', 'datadir', ASSETS_DIR);
	uci.set('xray', 'config', 'format', 'json');
	return true;
}

function cleanup_uci_candidate() {
	for (let name in UCI_CONFIGS) {
		unlink(UCI_CANDIDATE + '/' + name);
		unlink(UCI_CANDIDATE_DELTA + '/' + name);
	}
}

function stage_uci(configure) {
	mkdir(UCI_CANDIDATE);
	chmod(UCI_CANDIDATE, 0700);
	mkdir(UCI_CANDIDATE_DELTA);
	chmod(UCI_CANDIDATE_DELTA, 0700);
	cleanup_uci_candidate();

	for (let name in UCI_CONFIGS) {
		let content = readfile('/etc/config/' + name);
		if (writefile(UCI_CANDIDATE + '/' + name, content == null ? '' : content) == null) {
			cleanup_uci_candidate();
			return result_error('Не удалось создать временный UCI-кандидат', '', 'startup_error');
		}
	}

	let candidate = cursor(UCI_CANDIDATE, UCI_CANDIDATE_DELTA);
	if (!configure(candidate)) {
		cleanup_uci_candidate();
		return result_error('Не удалось сформировать временный UCI-кандидат', '', 'startup_error');
	}
	for (let name in UCI_CONFIGS)
		if (!candidate.commit(name)) {
			cleanup_uci_candidate();
			return result_error('Временный UCI-кандидат не прошёл проверку', '', 'compatibility_error');
		}

	return { ok: true };
}

function prepare_uci_candidate(outbounds, rules, final, enabled, clients, rulesets, ruleset_detour, ruleset_interval, bootstrap, resolve_all, tunnel_dns, full_tunnel_dns) {
	return stage_uci(function(candidate) {
		return configure_uci(candidate, outbounds, rules, final, enabled, clients, rulesets, ruleset_detour, ruleset_interval, bootstrap, resolve_all, tunnel_dns, full_tunnel_dns);
	});
}

function activate_uci_candidate() {
	for (let name in UCI_CONFIGS)
		if (!rename(UCI_CANDIDATE + '/' + name, '/etc/config/' + name))
			return false;
	chmod('/etc/config/zarap', 0600);
	return true;
}

// The order of the sections in the file is the order of the rules, and the
// first match wins — so this must not be sorted or deduplicated on the way out.
function saved_rules() {
	let uci = cursor(), rules = [];
	uci.load('zarap');
	uci.foreach('zarap', 'rule', function(section) {
		let clients = [];
		for (let value in uci_list(section.client)) {
			let mac = normalize_mac(value);
			if (mac)
				push(clients, mac);
		}
		// Ссылки на категории сохраняем до проверки в validate_rules.
		// Потеря ссылки могла бы превратить правило в безусловное.
		let domains = [], sets = [], ranges = [], ports = [];
		for (let value in uci_list(section.rule_set))
			push(sets, lc(trim('' + value)));
		for (let value in uci_list(section.domain)) {
			let checked = normalize_domain(value);
			if (!checked.error)
				push(domains, checked.value);
		}
		for (let value in uci_list(section.ip_cidr)) {
			let checked = normalize_cidr(value);
			if (!checked.error)
				push(ranges, checked.value);
		}
		for (let value in uci_list(section.port)) {
			let checked = normalize_port(value);
			if (!checked.error)
				push(ports, checked.value);
		}
		let network = lc(trim('' + (section.network || '')));
		push(rules, {
			clients: clients,
			domains: domains,
			rule_sets: sets,
			ip_cidr: ranges,
			ports: ports,
			network: (network == 'tcp' || network == 'udp') ? network : '',
			target: section.target || ''
		});
	});
	return rules;
}

function saved_rulesets() {
	let uci = cursor(), rulesets = [];
	uci.load('zarap');
	uci.foreach('zarap', 'ruleset', function(section) {
		let tag = section['.name'];
		if (!valid_ruleset_tag(tag))
			return;
		let kind = lc(trim('' + (section.kind || 'geosite')));
		if (kind != 'geosite' && kind != 'geoip')
			kind = 'geosite';
		push(rulesets, {
			tag: tag,
			label: section.label || '',
			url: section.url || '',
			kind: kind
		});
	});
	return rulesets;
}

// Подключение для загрузки списков — одно на все списки, и живёт оно в main.
function saved_ruleset_detour() {
	let uci = cursor();
	uci.load('zarap');
	return uci.get('zarap', 'main', 'ruleset_detour') || 'direct';
}

// Расписание автообновления .dat-файлов — общее для блока geodata xray-core.
function saved_ruleset_interval() {
	let uci = cursor();
	uci.load('zarap');
	let raw = uci.get('zarap', 'main', 'ruleset_interval');
	if (raw == null)
		return RULESET_INTERVAL_DEFAULT;
	let value = lc(trim('' + raw));
	return (value == '' || value == 'off') ? '' : value;
}

function saved_bootstrap() {
	let uci = cursor();
	uci.load('zarap');
	return trim('' + (uci.get('zarap', 'main', 'bootstrap_dns') || '')) || BOOTSTRAP_DEFAULT;
}

function saved_tunnel_dns() {
	let uci = cursor();
	uci.load('zarap');
	return trim('' + (uci.get('zarap', 'main', 'tunnel_dns') || '')) || TUNNEL_DEFAULT;
}

function saved_full_tunnel_dns() {
	let uci = cursor();
	uci.load('zarap');
	return trim('' + (uci.get('zarap', 'main', 'full_tunnel_dns') || '')) || CLIENT_DNS_DEFAULT;
}

function saved_resolve_all() {
	let uci = cursor();
	uci.load('zarap');
	return uci.get('zarap', 'main', 'resolve_all') == '1';
}

function saved_final() {
	let uci = cursor();
	uci.load('zarap');
	return uci.get('zarap', 'main', 'final') || 'direct';
}

// Every device named by a rule is guarded, whatever that rule targets, and it
// stays guarded until the last rule naming it is deleted.
function guarded_macs(rules) {
	let macs = {};
	for (let rule in rules)
		for (let mac in rule.clients)
			macs[mac] = true;
	return macs;
}

function lease_addresses() {
	let leases = static_leases(), address_of = {};
	for (let mac, lease in leases.by_mac)
		address_of[mac] = lease.ip;
	return address_of;
}

// Where a device's traffic goes, in two parts, because one value would be a
// lie as soon as conditions by destination exist: `target` is where everything
// not covered by a narrower rule ends up, and `partial` numbers the rules that
// catch some of it on the way. Rules are numbered from one, as the page shows
// them, and collecting stops at the first rule that takes the device whole —
// anything after it is unreachable for this device.
function device_routing(mac, rules, final) {
	let partial = [], position = 0;
	for (let rule in rules) {
		position++;
		// A rule that names no device names every device.
		let named = !length(rule.clients || []);
		for (let value in (rule.clients || []))
			if (value == mac)
				named = true;
		if (!named)
			continue;
		if (conditional_rule(rule)) {
			push(partial, position);
			continue;
		}
		return { target: rule.target, partial: partial };
	}
	return { target: final, partial: partial };
}

// The link as saved, rebuilt from the section. One shape of a connection on the
// wire in both directions: the page shows this and sends it back, instead of a
// masked form going out and a real one coming in, with a rule about empty links
// holding the two together.
//
// It carries no fragment. The name is a field of its own on both sides, so the
// link needs no place to put one, and there is nothing to percent-encode.
function outbound_link(outbound) {
	if (!outbound)
		return '';
	return 'vless://' + outbound.uuid + '@' + outbound.server + ':' + outbound.server_port +
		'?encryption=none&security=reality&type=tcp' +
		'&sni=' + outbound.server_name +
		'&fp=' + (outbound.fingerprint || 'chrome') +
		'&pbk=' + outbound.public_key +
		(outbound.short_id ? '&sid=' + outbound.short_id : '') +
		(outbound.flow ? '&flow=' + outbound.flow : '');
}

function tproxy_pid() {
	let sockets = capture('/usr/sbin/ss -H -lntup sport = :' + CAPTURE_PORT);
	let owner = match(sockets.output, /"xray",pid=([0-9]+)/);
	return sockets.code == 0 && owner ? owner[1] : null;
}

function client_dns_listening(pid) {
	let sockets = capture('/usr/sbin/ss -H -lntup sport = :' + CLIENT_DNS_PORT);
	if (sockets.code != 0)
		return false;
	let tcp = false, udp = false;
	for (let line in split(sockets.output, '\n')) {
		if (index(line, '"xray",pid=' + pid + ',') < 0)
			continue;
		if (match(trim(line), /^tcp\s/)) tcp = true;
		if (match(trim(line), /^udp\s/)) udp = true;
	}
	return tcp && udp;
}

// nft may print singleton sets without braces and reorder their elements.
// Keep concatenated IP . MAC entries intact and compare whole tokens.
function dns_rule_members(chain, field, verdict) {
	let members = {};
	for (let line in split(lc(chain), '\n')) {
		let start = index(line, field + ' ');
		let end = index(line, ' meta l4proto ');
		if (start < 0 || end <= start || index(line, ' th dport 53 ' + verdict) < 0)
			continue;
		start += length(field) + 1;
		let values = replace(substr(line, start, end - start), /[{}]/g, '');
		for (let item in split(values, ','))
			members[trim(item)] = true;
	}
	return members;
}

function client_dns_firewall(enabled, clients) {
	let cmd = '/usr/sbin/nft -n list chain inet fw4 zarap_';
	let pre = capture(cmd + 'prerouting');
	if (pre.code != 0)
		return false;
	let macs = dns_rule_members(pre.output, 'ether saddr', 'drop');
	let ips = dns_rule_members(pre.output, 'ip saddr', 'drop');
	let field = 'ip saddr . ether saddr';
	let bypass = dns_rule_members(pre.output, field, 'return');
	for (let client in clients)
		if (!client.ip || !ips[client.ip] || !macs[lc(client.mac)])
			return false;
	let redirect = capture(cmd + 'dns_redirect 2>/dev/null');
	if (!enabled)
		return redirect.code != 0 && index(pre.output, ' th dport 53 return') < 0;

	let guard = capture(cmd + 'dns_guard');
	if (redirect.code != 0 || guard.code != 0)
		return false;
	let redirected = dns_rule_members(redirect.output, field, 'redirect to :' + CLIENT_DNS_PORT);
	let dropped = dns_rule_members(guard.output, field, 'drop');
	for (let client in clients) {
		let pair = client.ip + ' . ' + lc(client.mac);
		if (!bypass[pair] || !redirected[pair] || !dropped[pair])
			return false;
	}
	return true;
}

// Saved files survive upgrades. Verify the complete client mapping, including
// the terminal block, before declaring an old configuration protected.
function client_dot_configured(clients, value) {
	let dot = parse_full_tunnel_dns(value);
	if (!dot.ok)
		return false;
	try {
		let config = json(readfile(CONFIG));
		let expected = {}, valid = {}, via_vless = {};
		for (let client in clients)
			expected[client.ip + '/32'] = CLIENT_DNS_TAG + '-' + client.target;
		for (let out in config.outbounds) {
			if (out.protocol == 'vless')
				via_vless[out.tag] = true;
			let stream = out.streamSettings;
			let via = stream?.sockopt?.dialerProxy;
			let rules = out.settings?.rules;
			if (out.protocol == 'dns' && via && out.tag == CLIENT_DNS_TAG + '-' + via &&
				out.settings.rewriteNetwork == 'tcp' && out.settings.rewriteAddress == dot.host &&
				out.settings.rewritePort == dot.port && stream.security == 'tls' &&
				stream.tlsSettings?.serverName == dot.name && !stream.tlsSettings.allowInsecure &&
				length(rules || []) == 1 && rules[0].action == 'direct' && length(keys(rules[0])) == 1)
				valid[out.tag] = via;
		}
		for (let rule in config.routing.rules) {
			if (index(rule.inboundTag || [], CLIENT_DNS_TAG) < 0)
				continue;
			if (!rule.source)
				return rule.outboundTag == 'block' && !length(keys(expected)) && length(keys(rule)) == 3;
			if (length(keys(rule)) != 4 || !via_vless[valid[rule.outboundTag]])
				return false;
			for (let source in rule.source) {
				if (expected[source] != rule.outboundTag)
					return false;
				delete expected[source];
			}
		}
	}
	catch (e) {
		return false;
	}
	return false;
}

// nft may reorder members, wrap long sets or omit braces for a single value.
// Compare the entire allow list and both drop lists, including stale entries.
function lease_guard_matches(chain, guarded, addresses) {
	let pairs = [], ips = [], macs = [];
	for (let mac in guarded) {
		let ip = addresses[mac];
		if (!ip)
			return false;
		push(pairs, ip + ' . ' + lc(mac));
		push(ips, ip);
		push(macs, lc(mac));
	}

	let text = replace(lc(chain), /[{}]/g, ' ');
	text = trim(replace(text, /\s+/g, ' '));
	let rules = match(text, /chain zarap_lease_guard ip saddr \. ether saddr (.+) return ether saddr (.+) drop ip saddr (.+) drop$/);
	if (!rules)
		return false;
	let expected = [pairs, macs, ips];
	for (let i, members in expected) {
		let actual = map(split(rules[i + 1], ','), function(value) { return trim(value); });
		if (join(',', sort(actual)) != join(',', sort(members)))
			return false;
	}
	return true;
}

function check_runtime(enabled, wait_seconds, previous_pid) {
	let firewall = system('/usr/sbin/nft list chain inet fw4 zarap_killswitch_forward >/dev/null 2>&1') == 0 &&
		system('/usr/sbin/nft list chain inet fw4 zarap_prerouting >/dev/null 2>&1') == 0;
	let rules = saved_rules(), addresses = lease_addresses();
	let guarded = guarded_macs(rules);
	// Upgrading the package preserves old generated nft files.
	if (firewall && length(guarded)) {
		let live = capture('/usr/sbin/nft -n list chain inet fw4 zarap_lease_guard 2>/dev/null');
		firewall = live.code == 0 && lease_guard_matches(live.output, guarded, addresses) &&
			system('/usr/sbin/nft list chain inet fw4 zarap_prerouting | grep -q "jump zarap_lease_guard"') == 0;
	}
	let clients = client_dns_plan(rules, addresses, true);
	let needs_dns = length(clients) > 0;
	let dns_config = !needs_dns || (client_dns_firewall(enabled, clients) &&
		(!enabled || client_dot_configured(clients, saved_full_tunnel_dns())));
	if (!enabled)
		return { ok: firewall && dns_config, running: false, listener: false, firewall: firewall, routing: false, client_dns: dns_config };

	// procd can return while the old process still owns both ports. One
	// deadline covers the service and all sockets of the replacement process.
	let running, listener, dns_ready;
	for (let waited = 0; ; waited++) {
		running = system(['/etc/init.d/xray', 'running']) == 0;
		let pid = tproxy_pid();
		listener = !!pid && pid != previous_pid;
		dns_ready = !needs_dns || (listener && client_dns_listening(pid));
		if ((running && listener && dns_ready) || waited >= (wait_seconds || 0))
			break;
		system(['/bin/sleep', '1']);
	}
	let rule = system('/sbin/ip -4 rule show | grep -q "fwmark 0x5a52.*lookup 2022"') == 0;
	let route = system('/sbin/ip -4 route show table 2022 | grep -Eq "^local (default|0.0.0.0/0) dev lo"') == 0;
	return {
		ok: running && listener && firewall && rule && route && dns_config && dns_ready,
		running: running,
		listener: listener,
		firewall: firewall,
		client_dns: dns_config && dns_ready,
		routing: rule && route
	};
}

function restart_xray_checked() {
	let previous = tproxy_pid();
	if (system(['/etc/init.d/xray', 'restart']) != 0)
		return { ok: false, running: false };
	return check_runtime(true, LISTENER_WAIT, previous);
}

// Что журнал говорит о последних соединениях — за один проход. Отдельно от
// «что-то не соединяется» вынут неразрешившийся адрес сервера: это единственный
// отказ, который выглядит как полное здоровье. Соединения устанавливаются,
// ошибок нет, статус говорит «работает» — и ничего не работает. Один рабочий
// день ушёл на то, чтобы догадаться до строчки, которую программа знала.
function recent_failures(log) {
	let output = lc(log || '');
	// «… failed to dial …: lookup cdn1.aidar.one: i/o timeout»,
	// «… lookup cdn1.aidar.one on 1.1.1.1:53: no such host»,
	// «… app/dns: failed to lookup cdn1.aidar.one: …».
	// Двоеточие после имени отличает отказ от обычных debug-строк.
	let failed = match(output, /: lookup ([a-z0-9._-]+): /) ||
		match(output, /: lookup ([a-z0-9._-]+) on [^ ]+: /) ||
		match(output, /failed to lookup ([a-z0-9._-]+): /);
	if (failed)
		return { connection: true, unresolved: failed[1] };

	for (let marker in [
		'connection refused', 'network is unreachable', 'i/o timeout',
		'connection reset', 'reality handshake', 'tls handshake',
		'failed to dial', 'failed to process outbound'
	])
		if (index(output, marker) >= 0)
			return { connection: true, unresolved: '' };
	return { connection: false, unresolved: '' };
}

// logread отдаёт строки от старых к новым. Успешная операция Zarap
// закрывает прежнее предупреждение, но не маскирует следующий откат.
function geodata_rollback(log) {
	let warning = false;
	for (let line in split(lc(log || ''), '\n')) {
		if (index(line, 'failed to reload geodata after downloading assets, rolling back') >= 0)
			warning = true;
		else if (match(line, /zarap: xray geodata verified$/))
			warning = false;
	}
	return warning;
}

function xray_test(path) {
	return system(['/usr/bin/env', 'XRAY_LOCATION_ASSET=' + ASSETS_DIR, '/usr/bin/xray', 'run', '-test', '-c', path]);
}

function clear_assets_backup() {
	for (let entry in (lsdir(ASSETS_BACKUP_DIR) || []))
		if (entry != '.' && entry != '..')
			unlink(ASSETS_BACKUP_DIR + '/' + entry);
}

function backup_assets() {
	mkdir('/etc/zarap');
	chmod('/etc/zarap', 0700);
	mkdir(ASSETS_BACKUP_DIR);
	chmod(ASSETS_BACKUP_DIR, 0700);
	clear_assets_backup();

	let moved = [];
	for (let entry in (lsdir(ASSETS_DIR) || [])) {
		if (!match(entry, /\.dat$/))
			continue;
		if (!rename(ASSETS_DIR + '/' + entry, ASSETS_BACKUP_DIR + '/' + entry)) {
			for (let name in moved)
				rename(ASSETS_BACKUP_DIR + '/' + name, ASSETS_DIR + '/' + name);
			return { ok: false, files: [] };
		}
		push(moved, entry);
	}
	return { ok: true, files: moved };
}

function restore_assets(files) {
	for (let entry in (lsdir(ASSETS_DIR) || []))
		if (match(entry, /\.(dat|tmp)$/))
			unlink(ASSETS_DIR + '/' + entry);

	let ok = true;
	for (let name in (files || []))
		if (!rename(ASSETS_BACKUP_DIR + '/' + name, ASSETS_DIR + '/' + name))
			ok = false;
	if (ok)
		clear_assets_backup();
	return ok;
}

function cleanup_stale_assets(assets) {
	for (let name in (lsdir(PREVIEW_DIR) || []))
		unlink(PREVIEW_DIR + '/' + name);
	let keep = {};
	for (let asset in (assets || []))
		keep[asset.file] = true;
	for (let entry in (lsdir(ASSETS_DIR) || []))
		if ((match(entry, /\.dat$/) || match(entry, /\.tmp$/)) && !keep[entry])
			unlink(ASSETS_DIR + '/' + entry);
}

// GeoSiteList и GeoIPList — последовательность protobuf-записей с полем
// country_code. Читаем лишь заголовки, пропуская домены и подсети через seek.
function dat_varint(buf, cursor) {
	let value = 0;
	for (let shift = 0; shift <= 28 && cursor.i < length(buf); shift += 7) {
		let b = ord(buf, cursor.i++);
		value |= (b & 127) << shift;
		if (b < 128)
			return value;
	}
	return null;
}

function read_dat_index(fd, size, kind) {
	let names = {}, pos = 0, count = 0;
	let invalid = input_error('Некорректный или неполный файл .dat');
	while (pos < size) {
		if (++count > 8192)
			return input_error('В файле больше 8192 категорий');
		if (!fd.seek(pos))
			return invalid;
		let buf = fd.read(128);
		let c = { i: 1 };
		if (!buf || ord(buf, 0) != 10)
			return invalid;
		let len = dat_varint(buf, c);
		if (!len)
			return invalid;
		let end = c.i + len;
		if (pos + end > size || ord(buf, c.i++) != 10)
			return invalid;
		let n = dat_varint(buf, c);
		if (!n || c.i + n > end)
			return invalid;
		// В сторонних базах бывают неподдерживаемые имена. Не читаем
		// длинное имя целиком и не отбрасываем соседние категории.
		let name = n <= 64 ? lc(substr(buf, c.i, n)) : '';
		if (!match(name, /^[a-z0-9_!@.-]+$/)) {
			pos += end;
			continue;
		}
		names[name] = true;
		c.i += n;
		// В первом элементе Domain — type или value, у CIDR — байты IP.
		if (c.i < end && ord(buf, c.i++) == 18) {
			let child = dat_varint(buf, c);
			if (!child || c.i + child > end || c.i >= length(buf))
				return invalid;
			let field = ord(buf, c.i);
			if (kind == 'geoip' ? field != 10 : (field != 8 && field != 18))
				return input_error('Содержимое .dat не соответствует выбранному типу ' + kind);
		}
		pos += end;
	}
	if (!count)
		return invalid;
	if (!length(keys(names)))
		return input_error('В файле нет поддерживаемых категорий');
	return { ok: true, categories: sort(keys(names)), size: size };
}

function dat_index(path, kind) {
	let fd = open(path, 'r');
	if (!fd)
		return input_error('Файл .dat недоступен');
	let result = read_dat_index(fd, stat(path)?.size || 0, kind);
	fd.close();
	return result;
}

function verify_categories(plan) {
	let indexes = {};
	for (let ref in keys(plan.by_tag || {})) {
		let rs = plan.by_tag[ref];
		if (!indexes[rs.file]) {
			let info = dat_index(ASSETS_DIR + '/' + rs.file, rs.kind);
			if (!info.ok)
				return info;
			indexes[rs.file] = {};
			for (let name in info.categories)
				indexes[rs.file][name] = true;
		}
		if (!indexes[rs.file][rs.category] &&
			!(rs.kind == 'geosite' && indexes[rs.file][split(rs.category, '@')[0]]))
			return input_error('В файле .dat отсутствует категория ' + ref);
	}
	return { ok: true };
}

function fresh_preview(path) {
	let info = stat(path);
	return info && info.size > 0 && info.mtime >= time() - 900;
}

function cached_dat(path, saved) {
	if (!saved || !(stat(path)?.size > 0))
		return null;
	let info = dat_index(path, saved.kind);
	return info.ok ? info : null;
}

function overlay_free() {
	for (let line in split(capture('/bin/df -k /overlay').output, '\n')) {
		let fields = split(trim(line), /[ \t]+/);
		if (length(fields) >= 4 && match(fields[3], /^[0-9]+$/))
			return int(fields[3]) * 1024;
	}
	return null;
}

// На /overlay оставляем 1 МиБ под конфигурацию и откат. Пересчитываем
// перед каждым файлом, поскольку в одном применении может быть несколько баз.
function dat_limit(preview) {
	let max_bytes = 32 * 1024 * 1024;
	let free = preview ? null : overlay_free();
	if (free == null || free >= max_bytes + 1048576)
		return max_bytes;
	return free > 1048576 ? free - 1048576 : 0;
}

// Первичное скачивание и принудительное обновление .dat-файлов.
// При detour == 'direct' качает curl напрямую; при detour == 'out_N' поднимает
// короткоживущий xray с SOCKS5 на 127.0.0.1:17893 и качает через него.
function fetch_assets(assets, outbounds, detour, bootstrap, force, created, preview) {
	if (!length(assets || []))
		return { ok: true, downloaded: 0 };

	let dir = preview ? PREVIEW_DIR : ASSETS_DIR;
	if (!preview) {
		mkdir('/etc/zarap');
		chmod('/etc/zarap', 0700);
	}
	mkdir(dir, preview ? 0700 : 0755);
	chmod(dir, preview ? 0700 : 0755);

	// Повторно используем кэш только для уже сохранённых источников.
	let known = {};
	if (!force)
		for (let rs in saved_rulesets())
			known[rs.url] = rs;
	let pending = [];
	for (let asset in assets) {
		let path = dir + '/' + asset.file;
		if (!force && cached_dat(path, known[asset.url]))
			continue;
		let cached = PREVIEW_DIR + '/' + asset.file;
		if (!force && created != null && fresh_preview(cached)) {
			let tmp = dir + '/.' + asset.file + '.tmp';
			unlink(tmp);
			if (stat(cached)?.size > dat_limit(false))
				return result_error('Недостаточно места на /overlay для сохранения файла .dat');
			if (system(['/bin/cp', cached, tmp]) != 0 || !chmod(tmp, 0644) || !rename(tmp, path)) {
				unlink(tmp);
				return result_error('Не удалось сохранить файл .dat. Проверьте свободное место на роутере.');
			}
			push(created, asset.file);
			// Копия в RAM нужна для повтора вплоть до успешного применения.
			continue;
		}
		push(pending, asset);
	}
	if (!length(pending))
		return { ok: true, downloaded: 0 };

	let proxy_url = '';
	let helper_pid = '';
	if (detour && detour != 'direct') {
		let target_out = null;
		for (let outbound in (outbounds || []))
			if (outbound.tag == detour)
				target_out = outbound;
		if (!target_out)
			return result_error('Не найдено подключение для загрузки списков: ' + detour, '', 'input_error');

		let parsed_bootstrap;
		if (is_domain(target_out.server)) {
			parsed_bootstrap = parse_bootstrap(bootstrap);
			if (!parsed_bootstrap.ok)
				return parsed_bootstrap;
		}
		let helper_outbounds = [outbound_json(target_out)];
		let helper_config = {
			log: { loglevel: 'error' },
			inbounds: [{
				tag: 'fetch-socks',
				listen: '127.0.0.1',
				port: FETCH_SOCKS_PORT,
				protocol: 'socks',
				settings: { udp: false }
			}],
			outbounds: helper_outbounds
		};
		if (parsed_bootstrap) {
			helper_config.dns = {
				queryStrategy: 'UseIPv4',
				servers: [xray_dns_server(parsed_bootstrap, true, BOOTSTRAP_TAG, [], false)]
			};
			if (parsed_bootstrap.scheme == 'udp') {
				push(helper_outbounds, { tag: 'direct', protocol: 'freedom' });
				helper_config.routing = {
					rules: [{ type: 'field', inboundTag: [BOOTSTRAP_TAG], outboundTag: 'direct' }]
				};
			}
		}
		let sockets = '/usr/sbin/ss -H -lntp sport = :' + FETCH_SOCKS_PORT;
		let before = capture(sockets);
		if (before.code != 0 || before.output)
			return result_error('Не удалось подтвердить, что порт временного SOCKS свободен: ' + FETCH_SOCKS_PORT);

		// The config contains credentials. Never open an existing file or
		// publish it with default permissions, even for the first write.
		mkdir(PREVIEW_DIR, 0700);
		let directory = lstat(PREVIEW_DIR);
		if (directory?.type != 'directory' || directory.uid != 0 || !chmod(PREVIEW_DIR, 0700))
			return result_error('Недоступен закрытый каталог для временного конфига Xray');
		unlink(FETCH_CONFIG_TMP);
		let file = open(FETCH_CONFIG_TMP, 'wx', 0600);
		if (!file)
			return result_error('Не удалось создать временный конфиг Xray для загрузки списков', '', 'startup_error');
		let content = sprintf('%J', helper_config) + '\n';
		let written = file.write(content);
		if (!file.close() || written != length(content)) {
			unlink(FETCH_CONFIG_TMP);
			return result_error('Не удалось записать временный конфиг Xray', '', 'startup_error');
		}

		let started = capture('/usr/bin/xray run -c ' + FETCH_CONFIG_TMP + ' </dev/null >/dev/null 2>&1 & echo $!');
		helper_pid = trim(started.output || '');
		if (!match(helper_pid, /^[0-9]+$/)) {
			unlink(FETCH_CONFIG_TMP);
			return result_error('Не удалось запустить временный xray для загрузки списков через ' + detour, '', 'startup_error');
		}
		let ready = false;
		for (let waited = 0; waited < 4; waited++) {
			let socks = capture(sockets);
			if (socks.code == 0 && index(socks.output, '"xray",pid=' + helper_pid + ',') >= 0) {
				ready = true;
				break;
			}
			system(['/bin/sleep', '1']);
		}
		unlink(FETCH_CONFIG_TMP);
		if (!ready) {
			system(['/bin/kill', helper_pid]);
			return result_error('Временный xray для загрузки списков не открыл локальный SOCKS-порт', '', 'startup_error');
		}
		proxy_url = 'socks5h://127.0.0.1:' + FETCH_SOCKS_PORT;
	}

	let failed_msg = '';
	for (let asset in pending) {
		let tmp = dir + '/.' + asset.file + '.tmp';
		unlink(tmp);
		let cmd = ['/usr/bin/curl', '-fsSL', '--proto', '=https', '--proto-redir', '=https',
			'--max-redirs', '5', '--globoff', '--connect-timeout', '15', '--max-time', '90'];
		let limit = dat_limit(preview);
		if (!limit) {
			failed_msg = 'Недостаточно места на /overlay для загрузки файла .dat';
			break;
		}
		push(cmd, '--max-filesize', '' + limit);
		if (proxy_url) {
			push(cmd, '--proxy');
			push(cmd, proxy_url);
		}
		push(cmd, '-o');
		push(cmd, tmp);
		push(cmd, asset.url);

		let code = system(cmd);
		let bytes = stat(tmp)?.size || 0;
		if (code != 0 || !bytes || bytes > limit) {
			let too_big = code == 63 || bytes > limit;
			unlink(tmp);
			failed_msg = too_big ? 'Файл .dat превышает лимит загрузки (' + limit + ' байт)' :
				'Не удалось скачать список ' + asset.file + ' (' + asset.url + ')';
			break;
		}
		if (!chmod(tmp, 0644) || !rename(tmp, dir + '/' + asset.file)) {
			unlink(tmp);
			failed_msg = 'Не удалось сохранить список ' + asset.file + ' в ' + dir;
			break;
		}
		if (created != null)
			push(created, asset.file);
	}

	if (helper_pid)
		system(['/bin/kill', helper_pid]);
	if (failed_msg)
		return result_error(failed_msg, '', 'startup_error');
	return { ok: true, downloaded: length(pending) };
}

// Предпросмотр не трогает рабочий каталог Xray. Ограничиваем расход tmpfs
// и повторно используем файл при применении в течение 15 минут.
function inspect_ruleset(args) {
	let validated = validate_rulesets([{ tag: 'rs_1', url: args.url, kind: args.kind }]);
	if (!validated.ok)
		return validated;
	let rs = validated.rulesets[0];
	let file = asset_filename(rs.url);
	for (let saved in saved_rulesets()) {
		if (saved.url != rs.url || saved.kind != rs.kind)
			continue;
		let info = cached_dat(ASSETS_DIR + '/' + file, saved);
		if (info)
			return info;
	}

	let via = validate_outbounds(args.ruleset_detour && args.ruleset_detour != 'direct' ? args.outbounds : []);
	if (!via.ok)
		return via;
	let tags = {};
	for (let outbound in via.outbounds)
		tags[outbound.tag] = true;
	let route = validate_ruleset_detour(args.ruleset_detour, tags);
	if (!route.ok)
		return route;

	let path = PREVIEW_DIR + '/' + file;
	if (fresh_preview(path)) {
		let cached = dat_index(path, rs.kind);
		if (cached.ok)
			return cached;
	}
	let used = 0;
	for (let name in (lsdir(PREVIEW_DIR) || [])) {
		let old = PREVIEW_DIR + '/' + name;
		if (!fresh_preview(old))
			unlink(old);
		else
			used += stat(old)?.size || 0;
	}
	if (used > 16 * 1024 * 1024)
		for (let name in (lsdir(PREVIEW_DIR) || []))
			unlink(PREVIEW_DIR + '/' + name);
	let fetched = fetch_assets([{ file: file, url: rs.url }], via.outbounds, route.detour,
		args.bootstrap_dns, true, null, true);
	if (!fetched.ok)
		return fetched;
	let info = dat_index(path, rs.kind);
	if (!info.ok)
		unlink(path);
	return info;
}

// До успешного запуска новые файлы принадлежат только текущей попытке.
// Не трогаем уже существовавшие файлы других категорий и рабочего конфига.
function discard_downloads(created) {
	for (let file in created)
		unlink(ASSETS_DIR + '/' + file);
}

function stage_firewall(rules, address_of, proxying) {
	let lan = lan_device();
	// A redirect without an interface condition would capture traffic arriving
	// from the WAN, so an unanswered ubus has to fail the apply outright.
	if (!lan)
		return result_error('Не удалось определить LAN-интерфейс через ubus', '', 'startup_error');

	let guarded = [];
	for (let mac in guarded_macs(rules)) {
		if (!address_of[mac])
			return input_error('Для устройства ' + mac + ' отсутствует статический IPv4-адрес');
		push(guarded, { mac: mac, ip: address_of[mac] });
	}

	let client_dns = client_dns_plan(rules, address_of);
	if (proxying && length(client_dns)) {
		let sockets = capture('/usr/sbin/ss -H -lntup sport = :' + CLIENT_DNS_PORT);
		if (sockets.code != 0)
			return result_error('Не удалось проверить порт защищённого DNS ' + CLIENT_DNS_PORT);
		for (let line in split(sockets.output, '\n'))
			if (trim(line) && (index(line, '"xray"') < 0 || !length(saved_outbounds())))
				return result_error('Порт защищённого DNS ' + CLIENT_DNS_PORT + ' уже занят');
	}
	let nft = nft_config(guarded, lan, proxying, client_dns);
	if (writefile(NFT_TMP, nft) == null) {
		unlink(NFT_TMP);
		return result_error('Не удалось создать временный файл nftables', '', 'startup_error');
	}
	if (writefile(NFT_CHECK, 'table inet zarap_check {\n' + nft + '}\n') == null) {
		unlink(NFT_TMP);
		return result_error('Не удалось создать файл проверки nftables', '', 'startup_error');
	}

	if (system(['/usr/sbin/nft', '-c', '-f', NFT_CHECK]) != 0) {
		unlink(NFT_TMP); unlink(NFT_CHECK);
		return result_error('nftables отклонил сгенерированные правила', '', 'compatibility_error');
	}
	return { ok: true, guarded: map(guarded, function(client) { return client.ip; }), lan: lan };
}

function validate_candidate(outbounds, rules, final, clients, proxying, rulesets, ruleset_detour, ruleset_interval, bootstrap, resolve_all, tunnel_dns, dry_run, full_tunnel_dns) {
	let address_of = {};
	for (let client in clients)
		address_of[client.mac] = client.ip;
	let skip_assets = null;
	if (dry_run) {
		let plan = ruleset_plan(rules, rulesets);
		for (let asset in plan.assets) {
			if (!access(ASSETS_DIR + '/' + asset.file)) {
				if (!skip_assets)
					skip_assets = {};
				skip_assets[asset.file] = true;
			}
		}
	}

	mkdir('/etc/zarap');
	chmod('/etc/zarap', 0700);
	let xray = sprintf('%J', xray_config(outbounds, rules, final, address_of, rulesets, ruleset_detour, bootstrap, resolve_all, tunnel_dns, skip_assets, ruleset_interval, full_tunnel_dns)) + '\n';
	if (writefile(CONFIG_TMP, xray) == null) {
		unlink(CONFIG_TMP);
		return result_error('Не удалось создать временный файл Xray', '', 'startup_error');
	}
	chmod(CONFIG_TMP, 0600);
	if (xray_test(CONFIG_TMP) != 0) {
		unlink(CONFIG_TMP);
		return result_error('Установленный xray-core отклонил сгенерированную конфигурацию', '', 'compatibility_error');
	}
	let candidate = stage_firewall(rules, address_of, proxying);
	if (!candidate.ok)
		unlink(CONFIG_TMP);
	return candidate;
}

// firewall4 rebuilds the chains from the generated file but leaves the contents
// of existing sets alone: a set declared without elements does not clear one
// that is already populated. Reloading with an empty client list therefore left
// the previous addresses in the kernel, so a deselected device stayed in the
// kill switch and kept having its traffic sent to a TProxy port nothing was
// listening on. Drive the live sets to the intended contents explicitly.
function sync_live_sets(guarded_ips) {
	let direct = direct_networks();
	let wanted = {
		zarap_guarded_v4: guarded_ips,
		zarap_direct_v4: direct.v4,
		zarap_direct_v6: direct.v6
	};

	// One transaction, so the sets never sit half-updated, and the output is
	// kept: swallowing nft's message here left a failure with nothing to act on.
	let script = '';
	for (let name, elements in wanted) {
		script += 'flush set inet fw4 ' + name + '\n';
		if (length(elements))
			script += 'add element inet fw4 ' + name + ' { ' + join(', ', elements) + ' }\n';
	}
	if (writefile(NFT_SYNC, script) == null)
		return { ok: false, output: 'не удалось записать ' + NFT_SYNC };

	let applied = capture('/usr/sbin/nft -f ' + NFT_SYNC + ' 2>&1');
	unlink(NFT_SYNC);
	return { ok: applied.code == 0, output: applied.output };
}

// Reads back what the kernel holds, so an apply cannot report success while the
// device is still caught by rules that were only cleared on paper.
function live_clients_match(guarded_ips) {
	let live = capture('/usr/sbin/nft list set inet fw4 zarap_guarded_v4').output;
	for (let address in guarded_ips)
		if (index(live, address) < 0)
			return false;
	if (!length(guarded_ips) && index(live, 'elements') >= 0)
		return false;
	return true;
}

function rollback(backups) {
	let ok = true;
	for (let path, content in backups) {
		if (content == null)
			unlink(path);
		else if (writefile(path, content) == null)
			ok = false;
	}
	chmod('/etc/config/zarap', 0600);
	unlink(CONFIG_TMP); unlink(NFT_TMP); unlink(NFT_CHECK); cleanup_uci_candidate();
	if (system(['/etc/init.d/firewall', 'reload']) != 0) ok = false;
	// The restored rules keep their kill switch whatever the master switch says.
	let restored_addresses = lease_addresses(), restored_guarded = [];
	for (let mac in guarded_macs(saved_rules()))
		if (restored_addresses[mac])
			push(restored_guarded, restored_addresses[mac]);
	let resynced = sync_live_sets(restored_guarded);
	if (!resynced.ok) {
		system(['/usr/bin/logger', '-t', 'zarap', 'nft sync failed during rollback: ' + resynced.output]);
		ok = false;
	}
	if (system(['/etc/init.d/dnsmasq', 'restart']) != 0) ok = false;
	if (system(['/etc/init.d/zarap', 'restart']) != 0) ok = false;
	if (system(['/etc/init.d/xray', 'restart']) != 0) ok = false;
	return ok;
}

function restore_update_files(backups, restart_proxy) {
	let ok = true;
	for (let path, content in backups) {
		if (content == null)
			unlink(path);
		else if (writefile(path, content) == null)
			ok = false;
	}
	chmod('/etc/config/zarap', 0600);
	if (system(['/etc/init.d/firewall', 'reload']) != 0) ok = false;
	if (system(['/etc/init.d/zarap', 'restart']) != 0) ok = false;
	if (restart_proxy) {
		if (system(['/etc/init.d/xray', 'restart']) != 0) ok = false;
	}
	else {
		system(['/etc/init.d/xray', 'stop']);
	}
	return ok;
}

function resource_conflict() {
	let listeners = capture('/usr/sbin/ss -H -lntup sport = :7893').output;
	if (listeners) {
		let configured = length(saved_outbounds()) > 0;
		for (let line in split(listeners, '\n'))
			if (trim(line) && (!configured || index(line, '"xray"') < 0))
				return result_error('Порт 7893 уже занят другим процессом');
	}

	let routes = capture('/sbin/ip -4 route show table 2022').output;
	for (let line in split(routes, '\n'))
		if (trim(line) && !match(trim(line), /^local (default|0\.0\.0\.0\/0) dev lo( |$)/))
			return result_error('Таблица маршрутизации 2022 уже используется другой конфигурацией');

	let rules = capture('/sbin/ip -4 rule show').output;
	for (let line in split(rules, '\n'))
		if (index(line, 'fwmark 0x5a52') >= 0 && index(line, 'lookup 2022') < 0)
			return result_error('Packet mark 0x5a52 уже используется другой таблицей маршрутизации');

	// nft prints the mark zero-padded, as "0x00005a52", so looking for the
	// literal 0x5a52 never matched and this guard did nothing. Zarap's own mark
	// also appears in zarap_protect_tproxy, which has to count as ours or every
	// apply would report a conflict against itself.
	let nft_rules = capture('/usr/sbin/nft -a list ruleset').output;
	let own_rules = capture('/usr/sbin/nft -a list chain inet fw4 zarap_prerouting').output +
		capture('/usr/sbin/nft -a list chain inet fw4 zarap_protect_tproxy').output;
	for (let line in split(nft_rules, '\n'))
		if (match(line, /0x0*5a52/) && index(own_rules, trim(line)) < 0)
			return result_error('Packet mark 0x5a52 уже используется другим правилом nftables');

	return { ok: true };
}

// Everything both apply and validate have to agree on, in one place: the
// connections, the rules that point at them, the leases the rules depend on and
// the target for whatever no rule matched.
function validate_request(args, enabled) {
	let outbound_result = validate_outbounds(args?.outbounds);
	if (!outbound_result.ok)
		return outbound_result;
	let outbounds = outbound_result.outbounds;

	let tags = {};
	for (let outbound in outbounds)
		tags[outbound.tag] = true;

	let ruleset_result = validate_rulesets(args?.rulesets);
	if (!ruleset_result.ok)
		return ruleset_result;
	let detour_result = validate_ruleset_detour(args?.ruleset_detour, tags);
	if (!detour_result.ok)
		return detour_result;
	let interval_result = validate_ruleset_interval(args?.ruleset_interval);
	if (!interval_result.ok)
		return interval_result;
	// Разбирается здесь, а не в генераторе: неверный адрес должен назваться
	// ошибкой ввода на странице, а не уехать в конфиг и упасть запуском.
	let bootstrap_result = parse_bootstrap(args?.bootstrap_dns);
	if (!bootstrap_result.ok)
		return bootstrap_result;
	let tunnel_result = parse_tunnel_dns(args?.tunnel_dns);
	if (!tunnel_result.ok)
		return tunnel_result;
	let dot = parse_full_tunnel_dns(args?.full_tunnel_dns);
	if (!dot.ok)
		return dot;
	let resolve_all = !!args?.resolve_all;
	// `local` читает /etc/resolv.conf, а он указывает на dnsmasq, который в этом
	// режиме шлёт всё нам же. Петля, и притом на весь домашний DNS сразу —
	// поэтому она не предупреждение, а отказ ввода.
	if (enabled && resolve_all && bootstrap_result.value == 'local')
		return input_error('Резолвер для всей сети не может быть local: dnsmasq отправляет запросы Zarap, ' +
			'а local спрашивает dnsmasq — получается петля. Укажите адрес резолвера, например https://1.1.1.1/dns-query');
	// Спрашивать имена через подключение можно, только если оно есть.
	if (enabled && resolve_all && !length(outbounds))
		return input_error('Резолв через подключение включён, но подключений нет');
	let declared = {};
	for (let ruleset in ruleset_result.rulesets)
		declared[ruleset.tag] = true;

	let rule_result = validate_rules(args?.rules, tags, declared);
	if (!rule_result.ok)
		return rule_result;
	let rules = rule_result.rules;

	let final = trim('' + (args?.final || 'direct'));
	if (!valid_target(final, tags))
		return input_error('Некорректная цель для остального трафика: ' + (final || '—'));

	// Capturing the whole LAN with nowhere to send it would put the household
	// through xray-core only to hand it straight back out.
	if (enabled && !length(outbounds))
		return input_error('Добавьте хотя бы одно подключение');

	let client_result = validate_clients(args?.clients);
	if (!client_result.ok)
		return client_result;

	// A rule names a MAC; the address comes from the static lease, so every
	// device under a rule has to have one.
	let offered = {};
	for (let client in client_result.clients)
		offered[client.mac] = true;
	for (let mac in guarded_macs(rules))
		if (!offered[mac])
			return input_error('Для устройства ' + mac + ' не указан статический IPv4-адрес');

	client_result = resolve_static_leases(client_result.clients);
	if (!client_result.ok)
		return client_result;

	return { ok: true, outbounds: outbounds, rules: rules, final: final,
		clients: client_result.clients, rulesets: ruleset_result.rulesets,
		ruleset_detour: detour_result.detour, ruleset_interval: interval_result.interval,
		bootstrap_dns: bootstrap_result.value,
		resolve_all: resolve_all, tunnel_dns: tunnel_result.value, full_tunnel_dns: dot.value };
}

// До первого успешного скачивания .dat-файлов запуск зависит от доступности
// источника списков и корректности указанных категорий.
function startup_hint(rulesets) {
	if (!length(rulesets || []))
		return '';
	let names = [];
	for (let ruleset in rulesets)
		push(names, ruleset.label ? (ruleset.label + ' (' + ruleset.tag + ')') : ruleset.tag);
	return 'Проверьте наборы правил: ' + join(', ', names) +
		'. Перед запуском xray-core файлы .dat должны быть скачаны в ' + ASSETS_DIR +
		' и содержать указанные категории — проверьте URL, категорию и подключение для ' +
		'загрузки списков. Причина отказа есть в журнале.';
}

function activate_candidate(candidate, enabled, replace_xray, rulesets) {
	let backups = {};
	for (let path in ['/etc/config/zarap', '/etc/config/dhcp', '/etc/config/xray', NFT_CONFIG])
		backups[path] = readfile(path);
	if (replace_xray)
		backups[CONFIG] = readfile(CONFIG);
	if (backups[CONFIG] != null) {
		writefile(CONFIG + '.bak', backups[CONFIG]);
		chmod(CONFIG + '.bak', 0600);
	}

	if (!activate_uci_candidate()) {
		let restored = rollback(backups);
		return result_error(restored ? 'Не удалось атомарно активировать UCI; изменения отменены' :
			'Критическая ошибка активации UCI и rollback; kill switch не отключался', '', 'startup_error');
	}
	if (system(['/etc/init.d/dnsmasq', 'restart']) != 0) {
		let restored = rollback(backups);
		return result_error(restored ? 'dnsmasq не принял static DHCP lease; изменения отменены' :
			'Критическая ошибка dnsmasq и rollback; kill switch не отключался', '', 'startup_error');
	}

	if ((replace_xray && !rename(CONFIG_TMP, CONFIG)) || !rename(NFT_TMP, NFT_CONFIG)) {
		let restored = rollback(backups);
		return result_error(restored ? 'Не удалось атомарно активировать файлы; изменения отменены' :
			'Критическая ошибка активации файлов и rollback; kill switch не отключался', '', 'startup_error');
	}
	if (replace_xray) chmod(CONFIG, 0600);
	unlink(NFT_CHECK);

	if (system(['/etc/init.d/firewall', 'reload']) != 0) {
		let restored = rollback(backups);
		return result_error(restored ? 'firewall4 не принял правила Zarap; восстановлена предыдущая конфигурация' :
			'Критическая ошибка firewall4 и rollback; загруженный kill switch не отключался', '', 'startup_error');
	}

	// Devices under a rule stay in the set even with Zarap switched off;
	// releasing one means deleting its rule, which is the only thing that opens
	// its WAN path.
	let live_guarded = candidate.guarded;
	let synced = sync_live_sets(live_guarded);
	if (!synced.ok || !live_clients_match(live_guarded)) {
		let restored = rollback(backups);
		return result_error(restored ? 'Правила firewall в ядре не совпали с сохранёнными; восстановлена предыдущая конфигурация' :
			'Критическая ошибка синхронизации правил и rollback; kill switch оставлен активным',
			synced.output, 'startup_error');
	}

	let health;
	if (enabled) {
		health = system(['/etc/init.d/zarap', 'restart']) == 0 ? restart_xray_checked() : { ok: false };
	}
	else {
		let stopped = system(['/etc/init.d/xray', 'stop']) == 0;
		health = system(['/etc/init.d/zarap', 'stop']) == 0 && stopped ? check_runtime(false) : { ok: false };
	}
	if (health.client_dns === false && (!enabled || health.listener)) {
		let restored = rollback(backups);
		return result_error(restored ? 'Не удалось включить защиту DNS устройств. Изменения отменены' :
			'Ошибка защиты DNS и отката. Проверьте правила firewall и Xray', '', 'startup_error');
	}
	if (!health.ok) {
		let restored = rollback(backups);
		let details = sprintf('%J', health);
		let hint = startup_hint(rulesets);
		return result_error(restored ? 'Локальная инфраструктура Zarap не прошла проверку; конфигурация восстановлена' :
			'Критическая ошибка проверки и rollback; kill switch оставлен активным',
			hint ? (hint + '\n' + details) : details, 'startup_error');
	}

	return { ok: true, enabled: enabled, health: health, kill_switch: health.firewall };
}

function apply_candidate(request, enabled, created) {
	let plan = ruleset_plan(request.rules, request.rulesets);
	if (enabled && length(plan.assets)) {
		let fetched = fetch_assets(plan.assets, request.outbounds,
			request.ruleset_detour, request.bootstrap_dns, false, created);
		if (!fetched.ok)
			return result_error(fetched.error, startup_hint(request.rulesets), fetched.kind);
		let checked = verify_categories(plan);
		if (!checked.ok)
			return checked;
	}

	let candidate = validate_candidate(request.outbounds, request.rules, request.final,
		request.clients, enabled, request.rulesets, request.ruleset_detour,
		request.ruleset_interval, request.bootstrap_dns,
		enabled && request.resolve_all, request.tunnel_dns, !enabled, request.full_tunnel_dns);
	if (!candidate.ok)
		return candidate;
	let uci_candidate = prepare_uci_candidate(request.outbounds, request.rules,
		request.final, enabled, request.clients, request.rulesets,
		request.ruleset_detour, request.ruleset_interval, request.bootstrap_dns,
		request.resolve_all, request.tunnel_dns, request.full_tunnel_dns);
	if (!uci_candidate.ok) {
		unlink(CONFIG_TMP); unlink(NFT_TMP); unlink(NFT_CHECK);
		return uci_candidate;
	}

	let result = activate_candidate(candidate, enabled, true, request.rulesets);
	if (!result.ok)
		return result;
	// Delete unused assets only once the running configuration has passed all checks.
	cleanup_stale_assets(plan.assets);
	clear_assets_backup();
	result.clients = request.clients;
	return result;
}

function apply_configuration(args) {
	let enabled = !!args?.enabled;
	let request = validate_request(args, enabled);
	if (!request.ok)
		return request;

	let conflict = resource_conflict();
	if (!conflict.ok)
		return conflict;

	let created = [];
	let result = apply_candidate(request, enabled, created);
	if (!result.ok)
		discard_downloads(created);
	return result;
}

function ipv4_number(ip) {
	let parts = split(ip || '', '.');
	if (length(parts) != 4)
		return null;
	let value = 0;
	for (let part in parts)
		value = (value * 256) + int(part);
	return value;
}

function ipv4_text(value) {
	return sprintf('%d.%d.%d.%d', (value >> 24) & 255, (value >> 16) & 255,
		(value >> 8) & 255, value & 255);
}

// The LAN prefix the router itself sits on, or null when ubus cannot say. Only
// the first address counts: a suggestion has to land somewhere the device can
// actually be reached, and that is the subnet its lease will come from.
function lan_ipv4() {
	let ubus = connect();
	if (!ubus)
		return null;
	let lan = ubus.call('network.interface.lan', 'status') || {};
	ubus.disconnect();
	let item = (lan['ipv4-address'] || [])[0];
	let mask = int(item?.mask);
	if (!item || !valid_ipv4(item.address || '') || mask < 8 || mask > 30)
		return null;
	return { address: item.address, mask: mask };
}

// Hands out addresses nothing on the LAN is using. A device no lease ever
// answered for has no address to show, and a rule cannot name it without one,
// so the page would otherwise offer an empty box and the apply would refuse
// what was left in it. Every reservation, every current lease and the router
// itself are excluded, and each address handed out is taken off the list, so
// two devices added at once do not get the same one.
function address_suggester() {
	let taken = {}, lan = lan_ipv4();
	for (let ip, lease in static_leases().by_ip)
		taken[ip] = true;
	for (let mac, lease in current_dhcp_leases())
		taken[lease.ip] = true;
	if (!lan)
		return function() { return ''; };

	taken[lan.address] = true;
	let size = 1 << (32 - lan.mask);
	let network = ipv4_number(lan.address) & ~(size - 1);
	// Walking a large subnet end to end is pointless work: the first free
	// address is normally a few steps in, and a full scan is bounded anyway.
	let limit = size - 1 < 1024 ? size - 1 : 1024;
	let next = 1;

	return function() {
		while (next < limit) {
			let candidate = ipv4_text(network + next);
			next++;
			if (!taken[candidate]) {
				taken[candidate] = true;
				return candidate;
			}
		}
		return '';
	};
}

// The capture covers the whole LAN, so a rule can name any device on it, not
// just a Wi-Fi client. Leases are therefore the base of the list — they know
// about wired hosts — and hostapd only adds what leases cannot tell: whether a
// station is associated right now, and on which radio.
function device_list(rules, final, include_macs) {
	let devices = {}, leases = static_leases();
	let dynamic_leases = current_dhcp_leases();
	let guarded = guarded_macs(rules);

	function record(mac) {
		if (!devices[mac]) {
			let lease = leases.by_mac[mac] || {};
			let dynamic = dynamic_leases[mac] || {};
			let routing = device_routing(mac, rules, final);
			devices[mac] = {
				mac: mac,
				name: lease.name || dynamic.name || ('Устройство ' + mac),
				ip: lease.ip || dynamic.ip || '',
				connected: false,
				wireless: false,
				has_static_lease: !!lease.ip,
				foreign_lease: !!lease.ip && !lease.managed,
				private_mac: is_private_mac(mac),
				guarded: !!guarded[mac],
				resolved_target: routing.target,
				partial_rules: routing.partial
			};
		}
		return devices[mac];
	}

	for (let mac in leases.by_mac)
		record(mac);
	for (let mac in dynamic_leases) {
		let device = record(mac);
		// A current lease is not proof of presence, but it is the best the DHCP
		// server can say about a wired host.
		device.connected = true;
	}
	// A device named by a rule belongs in the list even with no lease at all,
	// or the rule would refer to something the page cannot show.
	for (let mac in guarded)
		record(mac);
	// Imported devices need local suggestions even before their first DHCP
	// request. Only the router's saved rules determine current protection.
	for (let value in (include_macs || [])) {
		let mac = normalize_mac(value);
		if (mac && !is_private_mac(mac))
			record(mac);
	}

	let ubus = connect();
	if (ubus) {
		let objects = split(capture('/bin/ubus list "hostapd.*"').output, '\n');
		for (let object in objects) {
			if (!match(object, /^hostapd\.[A-Za-z0-9_.-]+$/))
				continue;
			let response = ubus.call(object, 'get_clients') || {};
			for (let raw_mac, station in (response.clients || {})) {
				let mac = normalize_mac(raw_mac);
				if (!mac) continue;
				let device = record(mac);
				device.connected = true;
				device.wireless = true;
				device.network = substr(object, 8);
				device.signal = station?.signal || 0;
			}
		}
		ubus.disconnect();
	}

	// Handed out only to the devices that have nothing, and only after the whole
	// list is known, so a suggestion never lands on an address already in it.
	let suggest = address_suggester();
	let result = [];
	for (let mac, device in devices) {
		if (!device.ip)
			device.suggested_ip = suggest();
		push(result, device);
	}
	return result;
}

// Что можно честно сказать про место: сколько занимают .dat-файлы списков в
// ASSETS_DIR и сколько осталось на разделе /overlay.
function cache_state() {
	let size = 0;
	for (let entry in (lsdir(ASSETS_DIR) || []))
		if (match(entry, /\.dat$/))
			size += stat(ASSETS_DIR + '/' + entry)?.size || 0;
	return { size: size, free: overlay_free() || 0 };
}

// Сколько доменов уезжает в наш резолвер: столько строк пересылки получит
// dnsmasq, и столько имён перестанут зависеть от провайдерского DNS.
function dns_forwarded(rules) {
	let names = {};
	let routes = dns_routes(rules);
	for (let tag in routes.order)
		for (let domain in routes.by_outbound[tag])
			names[substr(domain, 0, 1) == '.' ? substr(domain, 1) : domain] = true;
	return length(keys(names));
}

// True while the xray service runs on somebody else's configuration. Its
// failures then belong to that configuration, not to Zarap, and saying so keeps
// a crash-looping package default from reading as a Zarap fault.
function unmanaged_xray() {
	let uci = cursor();
	uci.load('xray');
	if (uci.get('xray', 'enabled', 'enabled') != '1')
		return false;
	let conffiles = uci_list(uci.get('xray', 'config', 'conffiles'));
	let confdir = trim('' + (uci.get('xray', 'config', 'confdir') || ''));
	return confdir != '' || length(conffiles) != 1 || conffiles[0] != CONFIG;
}

// Stop uses only committed settings. Keep the Xray file, leases and rules intact
// even if Xray itself is broken or an asset is no longer available.
function stop_configuration() {
	if (unmanaged_xray())
		return result_error('Служба Xray не управляется Zarap');
	let candidate = stage_firewall(saved_rules(), lease_addresses(), false);
	if (!candidate.ok)
		return candidate;
	let staged = stage_uci(function(uci) {
		if (!uci.load('zarap') || !uci.load('dhcp') || !uci.load('xray'))
			return false;
		configure_dnsmasq(uci, [], false, false);
		return uci.set('zarap', 'main', 'enabled', '0') && uci.set('xray', 'enabled', 'enabled', '0');
	});
	if (!staged.ok) {
		unlink(NFT_TMP); unlink(NFT_CHECK);
		return staged;
	}
	return activate_candidate(candidate, false, false, []);
}

function status(include_macs) {
	let uci = cursor();
	uci.load('zarap');
	let enabled = uci.get('zarap', 'main', 'enabled') == '1';
	let outbounds = saved_outbounds(), rules = saved_rules(), final = saved_final();
	let configured = length(outbounds) > 0;
	let health = check_runtime(enabled);
	let recent_log = capture('/sbin/logread -e xray -l 80').output;
	let failures = recent_failures(recent_log);
	let state = 'disabled', message = 'Zarap выключен';
	let held = !enabled && length(guarded_macs(rules)) > 0;
	if (!configured) {
		state = 'not_configured';
		message = unmanaged_xray() ?
			'Прокси ещё не настроен: вставьте VLESS Reality-ссылку. Служба xray сейчас работает не под управлением Zarap, со своей конфигурацией — её ошибки в журнале к Zarap не относятся' :
			'Прокси ещё не настроен: вставьте VLESS Reality-ссылку и включите Zarap';
	}
	else if (access(CONFIG) && xray_test(CONFIG) != 0) {
		state = 'compatibility_error';
		message = 'Установленный xray-core не принимает текущую конфигурацию';
	}
	else if (!health.firewall && (enabled || held)) {
		state = 'startup_error';
		message = 'Защита устройств по IP и MAC не подтверждена. Нажмите «Сохранить и применить» и проверьте состояние ещё раз.';
	}
	else if (!health.client_dns && (!enabled || health.listener)) {
		state = 'startup_error';
		message = 'Защита DNS для устройств с полным туннелем не подтверждена. Проверьте адреса DHCP, нажмите «Сохранить и применить» и проверьте состояние ещё раз.';
	}
	else if (enabled && !health.ok) {
		state = 'startup_error';
		message = 'Процесс, TProxy, nftables или policy routing не прошли проверку';
	}
	else if (enabled && failures.connection) {
		state = 'connection_error';
		// Неразрешившееся имя называется вместе с резолвером, которым его
		// пытались разрешить: без второго сообщение отправляет искать поломку
		// в подключении, тогда как чинится она одним полем на этой же странице.
		message = failures.unresolved ?
			'Имя сервера подключения не разрешается: ' + failures.unresolved +
				' через резолвер ' + saved_bootstrap() +
				'. Пока имя не разрешается, подключение не поднимается, и со стороны это выглядит как тишина: соединения устанавливаются, а трафик не идёт. Смените резолвер в поле «Резолвер адреса сервера» — например на local' :
			'Локальная инфраструктура работает, но в журнале есть ошибка соединения с прокси';
	}
	else if (enabled) {
		state = 'working';
		message = 'Zarap работает';
	}
	else if (held) {
		message = 'Zarap выключен. Устройства с правилами остаются без выхода в интернет: kill switch не пускает их напрямую. Удалите правило, чтобы вернуть устройству прямой доступ';
	}

	let in_use = {}, sets_in_use = {};
	if (final != 'direct' && final != 'block')
		in_use[final] = true;
	for (let rule in rules) {
		if (rule.target != 'direct' && rule.target != 'block')
			in_use[rule.target] = true;
		for (let tag in (rule.rule_sets || []))
			sets_in_use[split(tag, ':')[0]] = true;
	}

	// Ограничиваем суммарный размер ответа ubus. Остальные каталоги
	// редактор запросит через inspect_ruleset при открытии списка.
	let listed_sets = [], budget = 8192;
	for (let ruleset in saved_rulesets()) {
		let path = ASSETS_DIR + '/' + asset_filename(ruleset.url);
		let info = access(path) ? dat_index(path, ruleset.kind) : null;
		let include = info?.ok && length(info.categories) <= budget;
		if (include)
			budget -= length(info.categories);
		push(listed_sets, {
			size: info?.size,
			count: length(info?.categories || []),
			categories: include ? info.categories : null,
			tag: ruleset.tag,
			label: ruleset.label,
			url: ruleset.url,
			kind: ruleset.kind,
			in_use: !!sets_in_use[ruleset.tag]
		});
	}

	// Скачивание идёт через одно подключение на все списки, а подключение могли
	// удалить: тогда ни один список не обновится, и сказать об этом должен
	// интерфейс.
	let ruleset_detour = saved_ruleset_detour();
	let ruleset_detour_missing = ruleset_detour != 'direct' && !length(filter(outbounds,
		function(outbound) { return outbound.tag == ruleset_detour; }));

	let listed = [];
	for (let outbound in outbounds)
		push(listed, {
			tag: outbound.tag,
			label: outbound.label,
			link: outbound_link(outbound),
			in_use: !!in_use[outbound.tag]
		});

	return {
		ok: true,
		enabled: enabled,
		configured: configured,
		state: state,
		message: message,
		running: health.running,
		listener: health.listener,
		firewall: health.firewall,
		routing: health.routing,
		outbounds: listed,
		rulesets: listed_sets,
		geodata_rollback: geodata_rollback(recent_log),
		ruleset_detour: ruleset_detour,
		ruleset_detour_missing: ruleset_detour_missing,
		ruleset_interval: saved_ruleset_interval(),
		bootstrap_dns: saved_bootstrap(),
		resolve_all: saved_resolve_all(),
		tunnel_dns: saved_tunnel_dns(),
		full_tunnel_dns: saved_full_tunnel_dns(),
		cache: cache_state(),
		// Сколько имён резолвится через прокси. Ноль означает, что доменные
		// правила работают только против DPI: подменённый DNS они не обходят.
		dns: {
			forwarded: length(keys(dns_routes(rules).by_outbound)) ? dns_forwarded(rules) : 0,
			// Имя, которое не разрешилось, отдельным полем: страница показывает
			// его рядом с резолвером, а не только в общей строке состояния.
			unresolved: failures.unresolved,
			bootstrap: saved_bootstrap()
		},
		rules: rules,
		final: final,
		capture: { interface: lan_device(), active: enabled && health.listener },
		devices: device_list(rules, final, include_macs)
	};
}

// «Обновить сейчас». По расписанию .dat-файлы обновляет сам xray-core через
// блок geodata с горячей перезагрузкой; кнопка принудительно перекачивает
// используемые файлы с резервным копированием и откатом при ошибке.
function refresh_rulesets() {
	let rulesets = saved_rulesets();
	if (!length(rulesets))
		return input_error('На роутере нет ни одного списка: обновлять нечего');

	let plan = ruleset_plan(saved_rules(), rulesets);
	if (!length(plan.assets))
		return input_error('Ни один набор правил не используется в правилах: обновлять нечего');

	let uci = cursor();
	uci.load('zarap');
	let enabled = uci.get('zarap', 'main', 'enabled') == '1';

	let outbounds = saved_outbounds();
	let detour = saved_ruleset_detour();
	let bootstrap = saved_bootstrap();

	let backed = backup_assets();
	if (!backed.ok)
		return result_error('Не удалось отложить прежние .dat-файлы списков; ничего не менялось',
			ASSETS_DIR, 'operation_error');

	let fetched = fetch_assets(plan.assets, outbounds, detour, bootstrap, true);
	if (fetched.ok)
		fetched = verify_categories(plan);
	if (!fetched.ok) {
		if (!restore_assets(backed.files))
			return result_error(fetched.error + '. Не удалось вернуть прежние файлы', ASSETS_BACKUP_DIR, 'operation_error');
		if (fetched.kind == 'input_error')
			return input_error(fetched.error + '. Прежние файлы возвращены');
		return result_error('Списки не обновились: ' + fetched.error + '. Прежние файлы возвращены',
			startup_hint(rulesets), 'startup_error');
	}

	if (access(CONFIG) && xray_test(CONFIG) != 0) {
		if (!restore_assets(backed.files))
			return result_error('Проверка Xray не прошла. Не удалось вернуть прежние файлы', ASSETS_BACKUP_DIR, 'operation_error');
		return result_error('Скачанные .dat-файлы не прошли проверку xray-core (возможно, отсутствует указанная категория). Прежние файлы возвращены',
			startup_hint(rulesets), 'compatibility_error');
	}

	if (!enabled) {
		clear_assets_backup();
		return { ok: true, restarted: false, cache: cache_state() };
	}

	let health = restart_xray_checked();
	if (health.ok) {
		clear_assets_backup();
		return { ok: true, restarted: true, cache: cache_state(), health: health };
	}

	let restored = restore_assets(backed.files);
	let back = restart_xray_checked().ok;
	let details = startup_hint(rulesets) + '\n' + sprintf('%J', health);
	if (back)
		return result_error(restored ?
			'Списки не обновились: xray не поднялся с новыми файлами. Прежние файлы возвращены, служба работает на них' :
			'Списки не обновились: xray не поднялся, а прежних файлов для возврата не было',
			details, 'startup_error');
	return result_error('Списки не обновились, и вернуть службу не удалось; kill switch остаётся активным',
		details, 'startup_error');
}

function logs() {
	// Every connection, not just the first: missing one would put the uuid of a
	// second proxy into the log the user copies out.
	let secrets = [];
	for (let outbound in saved_outbounds())
		for (let key in ['uuid', 'public_key', 'short_id'])
			if (outbound[key] && (key != 'short_id' || length(outbound[key]) >= 8))
				push(secrets, outbound[key]);
	let output = capture('/sbin/logread -e zarap -e xray').output;
	let lines = split(output, '\n');
	if (length(lines) > 200)
		lines = slice(lines, length(lines) - 200);
	output = join('\n', lines);
	for (let secret in secrets)
		if (secret)
			while (index(output, secret) >= 0)
				output = replace(output, secret, '[скрыто]');
	output = replace(output, /vless:\/\/[^ \t\r\n"'<>]+/g, 'vless://[скрыто]');
	output = replace(output, /[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[1-5][0-9A-Fa-f]{3}-[89ABab][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}/g, '[скрыто]');
	output = replace(output, /"(public_key|private_key|short_id|publicKey|privateKey|shortId)"[ \t]*:[ \t]*"[^"]*"/g, '"секрет":"[скрыто]"');
	// Short Reality IDs like 01 also occur in timestamps and IP addresses.
	output = replace(output, /(^|[^a-z0-9_])(sid|short[_ -]?id)[ \t]*[=:][ \t]*["']?[0-9a-f]+["']?/gi, '$1$2=[скрыто]');
	return { ok: true, logs: output };
}

// apk 3 answers `info -v` with description lines ("name: summary"), never a
// version, so the installed version has to come from `list -I`, which prints
// "<name>-<version> <arch> {origin} (license) [installed]" — the same shape
// the upgradable listing uses.
function package_version(name) {
	let found = capture('/usr/bin/apk list -I ' + name + ' 2>/dev/null').output;
	let prefix = name + '-';
	for (let line in split(found, '\n')) {
		let value = split(trim(line), /[ \t]+/)[0] || '';
		if (index(value, prefix) == 0)
			return substr(value, length(prefix));
	}
	return '';
}

function candidate_version(name, line) {
	let value = split(line || '', /[ \t]+/)[0] || '';
	let prefix = name + '-';
	return index(value, prefix) == 0 ? substr(value, length(prefix)) : value;
}

function updates(refresh) {
	let refresh_code = 0, refresh_output = '';
	if (refresh) {
		// Keep apk's own message: an exit code alone leaves the user with
		// nothing to act on when a repository or its key is misconfigured.
		let refreshed = capture('/usr/bin/apk update 2>&1');
		refresh_code = refreshed.code;
		refresh_output = refreshed.output;
	}
	let upgradeable = capture('/usr/bin/apk list --upgradable 2>/dev/null').output;
	let components = {};
	for (let name in keys(COMPONENTS)) {
		let line = '';
		for (let candidate in split(upgradeable, '\n'))
			if (match(candidate, regexp('^' + name + '-')))
				line = candidate;
		components[name] = {
			installed: package_version(name),
			checked: refresh && refresh_code == 0,
			update_available: refresh && line != '',
			candidate: candidate_version(name, line)
		};
	}
	if (refresh_code != 0)
		return {
			ok: false,
			error: 'apk не смог обновить списки репозиториев',
			details: refresh_output,
			kind: 'operation_error',
			refresh_code: refresh_code,
			components: components
		};
	return { ok: true, refresh_code: refresh_code, components: components };
}

function update_component(name) {
	if (!COMPONENTS[name])
		return result_error('Обновление этого пакета запрещено');

	let current = status();
	if (current.enabled && !current.firewall)
		return result_error('Обновление запрещено: kill switch не активен');

	let backups = {};
	for (let path in ['/etc/config/zarap', '/etc/config/xray', CONFIG, NFT_CONFIG]) {
		let content = readfile(path);
		backups[path] = content;
		if (content != null) {
			writefile(path + '.bak', content);
			chmod(path + '.bak', 0600);
		}
	}

	if (name == 'xray-core')
		system(['/etc/init.d/xray', 'stop']);

	let code = system(['/usr/bin/apk', 'add', '--upgrade', name]);
	if (code != 0) {
		let recovered = name != 'xray-core' || !current.enabled || restore_update_files(backups, true);
		return result_error('apk не смог обновить ' + name + (recovered ?
			'; предыдущая конфигурация восстановлена, kill switch активен' :
			'; восстановление сервиса не удалось, kill switch оставлен активным'), '', 'startup_error');
	}

	if (access(CONFIG) && xray_test(CONFIG) != 0) {
		restore_update_files(backups, false);
		return result_error('Новая версия xray-core не принимает текущий конфиг; файлы восстановлены, сервис остановлен, kill switch активен', '', 'compatibility_error');
	}
	if (name == 'luci-app-zarap' && system([
		'/usr/bin/ucode', '-cdynlink=fs,dynlink=luci.http,dynlink=ubus,dynlink=uci',
		'-o', '/tmp/zarap-update.uc', '/usr/share/rpcd/ucode/zarap.uc'
	]) != 0) {
		restore_update_files(backups, current.enabled);
		return result_error('Новый код Zarap не прошёл проверку; конфигурационные файлы восстановлены, kill switch активен', '', 'compatibility_error');
	}
	unlink('/tmp/zarap-update.uc');

	if (system(['/etc/init.d/firewall', 'reload']) != 0) {
		restore_update_files(backups, current.enabled);
		return result_error('После обновления firewall4 отклонил правила; файлы восстановлены, kill switch не отключался', '', 'startup_error');
	}

	if (current.enabled) {
		if (system(['/etc/init.d/zarap', 'restart']) != 0) {
			restore_update_files(backups, true);
			return result_error('Пакет обновлён, но сервис не запустился; файлы восстановлены, kill switch активен', '', 'startup_error');
		}
		let health = restart_xray_checked();
		if (!health.ok) {
			restore_update_files(backups, true);
			return result_error('После обновления не прошла проверка процесса, TProxy, DNS, nftables или маршрутизации; файлы восстановлены', sprintf('%J', health), 'startup_error');
		}
	}

	if (name == 'luci-app-zarap')
		// reload rather than restart: rpcd re-execs on SIGHUP and thaws its sessions,
		// so updating Zarap no longer signs the user out of LuCI.
		system('(/bin/sleep 1; /etc/init.d/rpcd reload) >/dev/null 2>&1 &');
	return { ok: true, component: name, reload_required: name == 'luci-app-zarap' };
}

// rpcd builds each ubus policy from the *type* of the sample value given
// here, so a type name like 'bool' declares a string argument and the real
// boolean call is rejected with UBUS_STATUS_INVALID_ARGUMENT.
const methods = {
	status: {
		args: { include_macs: [] },
		call: function(request) { return status(request.args?.include_macs); }
	},
	validate: {
		args: { outbounds: [], rules: [], rulesets: [], ruleset_detour: '', ruleset_interval: '',
			bootstrap_dns: '', resolve_all: true, tunnel_dns: '', full_tunnel_dns: '', clients: [], final: '' },
		call: locked(function(request) {
			let checked = validate_request(request.args || {}, true);
			if (!checked.ok) return checked;
			let conflict = resource_conflict();
			if (!conflict.ok) return conflict;
			let candidate = validate_candidate(checked.outbounds, checked.rules,
				checked.final, checked.clients, true, checked.rulesets,
				checked.ruleset_detour, checked.ruleset_interval, checked.bootstrap_dns,
				checked.resolve_all, checked.tunnel_dns, true, checked.full_tunnel_dns);
			if (!candidate.ok) return candidate;
			let uci_candidate = prepare_uci_candidate(checked.outbounds, checked.rules,
				checked.final, true, checked.clients, checked.rulesets,
				checked.ruleset_detour, checked.ruleset_interval, checked.bootstrap_dns,
				checked.resolve_all, checked.tunnel_dns, checked.full_tunnel_dns);
			unlink(CONFIG_TMP); unlink(NFT_TMP); unlink(NFT_CHECK); cleanup_uci_candidate();
			if (!uci_candidate.ok) return uci_candidate;
			return {
				ok: true,
				outbounds: length(checked.outbounds),
				rules: length(checked.rules),
				rulesets: length(checked.rulesets),
				clients: length(checked.clients),
				capture: candidate.lan
			};
		})
	},
	apply: {
		args: { enabled: true, outbounds: [], rules: [], rulesets: [], ruleset_detour: '',
			ruleset_interval: '', bootstrap_dns: '', resolve_all: true, tunnel_dns: '', full_tunnel_dns: '',
			clients: [], final: '' },
		call: locked(function(request) {
			let result = apply_configuration(request.args || {});
			if (result.ok)
				system(['/usr/bin/logger', '-t', 'zarap', 'xray geodata verified']);
			return result;
		})
	},
	restart: {
		call: locked(function() {
			let code = system(['/etc/init.d/zarap', 'restart']);
			let health = code == 0 ? restart_xray_checked() : { ok: false };
			return health.ok ? { ok: true, health: health } :
				result_error('После перезапуска не прошла проверка процесса, TProxy, DNS, nftables или маршрутизации', sprintf('%J', health), 'startup_error');
		})
	},
	stop: { call: locked(function() { return stop_configuration(); }) },
	logs: { call: function() { return logs(); } },
	inspect_ruleset: {
		args: { url: '', kind: '', outbounds: [], ruleset_detour: '', bootstrap_dns: '' },
		call: locked(function(request) {
			return inspect_ruleset(request.args || {});
		})
	},
	refresh_rulesets: {
		call: locked(function() {
			let result = refresh_rulesets();
			if (result.ok)
				system(['/usr/bin/logger', '-t', 'zarap', 'xray geodata verified']);
			return result;
		})
	},
	updates: {
		args: { refresh: true },
		call: function(request) {
			let refresh = !!request.args?.refresh;
			if (!refresh) return updates(false);
			return locked(function() { return updates(true); })();
		}
	},
	update_component: {
		args: { name: '' },
		call: locked(function(request) {
			let name = request.args?.name || '';
			return update_component(name);
		})
	}
};

return { 'zarap': methods };
