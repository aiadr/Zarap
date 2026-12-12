// Minimal protobuf GeoSiteList / GeoIPList, including a multi-byte record length.
function field(number, data) {
	const len = data.length;
	const size = len < 128 ? [len] : [(len & 127) | 128, len >> 7];
	return Buffer.concat([Buffer.from([number * 8 + 2, ...size]), data]);
}

function group(name, entry, count = 1) {
	return field(1, Buffer.concat([field(1, Buffer.from(name)), ...Array(count).fill(field(2, entry))]));
}

const site = Buffer.concat([Buffer.from([8, 2]), field(2, Buffer.from('example.org'))]);
export const domains = Buffer.concat([group('YOUTUBE', site, 12), group('OPENAI', site)]);
export const ips = group('TELEGRAM', Buffer.from([10, 4, 192, 0, 2, 0, 16, 24]));
