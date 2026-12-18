/**
 * Addresses whose beacons are not recorded (EXCLUDE_IPS), so that the people
 * who run a site do not count themselves.
 *
 * The list is separated by commas, spaces or new lines. An entry is one IPv4 or
 * IPv6 address, or a CIDR block (203.0.113.0/24, 2001:db8:1:2::/64). Entries
 * that cannot be read are skipped.
 */

function parseIpv4(text) {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part) || Number(part) > 255) return null;
    value = (value << 8n) | BigInt(part);
  }
  return value;
}

function parseIpv6(text) {
  let source = text;
  // An IPv4 tail (::ffff:203.0.113.5) becomes two groups.
  const tail = /^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(source);
  if (tail) {
    const v4 = parseIpv4(tail[2]);
    if (v4 === null) return null;
    source = `${tail[1]}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const halves = source.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - head.length - rest.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill("0"), ...rest];
  let value = 0n;
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(group)) return null;
    value = (value << 16n) | BigInt(`0x${group}`);
  }
  return value;
}

/** Returns { value, bits } for an address, or null. IPv4 written as IPv6 counts as IPv4. */
export function parseIp(text) {
  const source = String(text || "").trim().replace(/^\[|\]$/g, "").replace(/%.*$/, "");
  if (!source) return null;
  if (!source.includes(":")) {
    const value = parseIpv4(source);
    return value === null ? null : { value, bits: 32 };
  }
  const value = parseIpv6(source);
  if (value === null) return null;
  if (value >> 32n === 0xffffn) return { value: value & 0xffffffffn, bits: 32 };
  return { value, bits: 128 };
}

function parseEntry(entry) {
  const slash = entry.indexOf("/");
  const address = parseIp(slash < 0 ? entry : entry.slice(0, slash));
  if (!address) return null;
  let prefix = address.bits;
  if (slash >= 0) {
    const text = entry.slice(slash + 1);
    if (!/^\d{1,3}$/.test(text) || Number(text) > address.bits) return null;
    prefix = Number(text);
  }
  const shift = BigInt(address.bits - prefix);
  return { bits: address.bits, shift, network: address.value >> shift };
}

/** True when `ip` is in the list. An empty list, or an address that cannot be read, is never excluded. */
export function isExcludedIp(ip, list) {
  if (!list || !ip) return false;
  const address = parseIp(ip);
  if (!address) return false;
  for (const entry of String(list).split(/[\s,]+/)) {
    if (!entry) continue;
    const rule = parseEntry(entry);
    if (rule && rule.bits === address.bits && address.value >> rule.shift === rule.network) return true;
  }
  return false;
}
