import { lookup } from "node:dns/promises";
import net from "node:net";

export type EgressMode = "strict" | "permissive";

export type DnsLookupFn = (host: string) => Promise<string[]>;

export interface ValidateOutboundUrlOptions {
  egressMode?: EgressMode;
  dnsLookup?: DnsLookupFn;
}

export interface SafeOutboundFetchOptions extends ValidateOutboundUrlOptions {
  fetcher?: typeof fetch;
}

export class EgressBlockedError extends Error {
  readonly statusCode: number;
  readonly url: string;
  readonly reason: string;

  constructor(
    message: string,
    url = "",
    reason = message,
    statusCode = 403,
  ) {
    super(message);
    this.name = "EgressBlockedError";
    this.url = url;
    this.reason = reason;
    this.statusCode = statusCode;
  }
}

export function resolveEgressMode(override?: EgressMode): EgressMode {
  if (override === "strict" || override === "permissive") {
    return override;
  }
  return process.env.HOOKLEDGER_EGRESS_MODE === "strict" ? "strict" : "permissive";
}

interface Ipv4Cidr {
  network: number;
  mask: number;
}

function ipv4TupleToUint32(a: number, b: number, c: number, d: number): number {
  return (((a << 24) | (b << 16) | (c << 8) | d) >>> 0);
}

function makeCidr(a: number, b: number, c: number, d: number, prefix: number): Ipv4Cidr {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return {
    network: (ipv4TupleToUint32(a, b, c, d) & mask) >>> 0,
    mask,
  };
}

const BLOCKED_IPV4_CIDRS: Ipv4Cidr[] = [
  makeCidr(0, 0, 0, 0, 8), // Current network
  makeCidr(10, 0, 0, 0, 8), // RFC1918
  makeCidr(100, 64, 0, 0, 10), // CGNAT / shared address space
  makeCidr(127, 0, 0, 0, 8), // Loopback
  makeCidr(169, 254, 0, 0, 16), // Link-local & cloud metadata (169.254.169.254)
  makeCidr(172, 16, 0, 0, 12), // RFC1918
  makeCidr(192, 168, 0, 0, 16), // RFC1918
  makeCidr(224, 0, 0, 0, 4), // Multicast
  makeCidr(240, 0, 0, 0, 4), // Reserved / broadcast
];

function parseIpv4(rawIp: string): number | null {
  const parts = rawIp.split(".");
  if (parts.length !== 4) {
    return null;
  }

  const nums: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) {
      return null;
    }
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      return null;
    }
    nums.push(n);
  }

  return ipv4TupleToUint32(nums[0], nums[1], nums[2], nums[3]);
}

function isBlockedIpv4Uint32(ipNum: number): boolean {
  for (const cidr of BLOCKED_IPV4_CIDRS) {
    if (((ipNum & cidr.mask) >>> 0) === cidr.network) {
      return true;
    }
  }
  return false;
}

function parseIpv6Groups(rawIp: string): number[] | null {
  let cleaned = rawIp.trim();
  if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
    cleaned = cleaned.slice(1, -1);
  }
  const zoneIdx = cleaned.indexOf("%");
  if (zoneIdx >= 0) {
    cleaned = cleaned.slice(0, zoneIdx);
  }
  if (!cleaned) {
    return null;
  }

  // Handle IPv4-embedded tail (e.g. ::ffff:127.0.0.1).
  const lastColon = cleaned.lastIndexOf(":");
  if (lastColon >= 0 && cleaned.slice(lastColon + 1).includes(".")) {
    const ipv4Tail = cleaned.slice(lastColon + 1);
    const parsedTail = parseIpv4(ipv4Tail);
    if (parsedTail === null) {
      return null;
    }
    const hi = ((parsedTail >>> 16) & 0xffff).toString(16);
    const lo = (parsedTail & 0xffff).toString(16);
    cleaned = `${cleaned.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const doubleColonParts = cleaned.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  let rawGroups: string[];
  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(":") : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(":") : [];
    const missing = 8 - (left.length + right.length);
    if (missing <= 0) {
      return null;
    }
    rawGroups = [...left, ...Array.from({ length: missing }, () => "0"), ...right];
  } else {
    rawGroups = cleaned.split(":");
    if (rawGroups.length !== 8) {
      return null;
    }
  }

  const groups: number[] = [];
  for (const g of rawGroups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) {
      return null;
    }
    groups.push(Number.parseInt(g, 16));
  }
  return groups;
}

export function isBlockedIp(rawIp: string): boolean {
  const unbracketed = rawIp.trim().replace(/^\[|\]$/g, "");
  const withoutZone = unbracketed.split("%")[0];

  const ipv4 = parseIpv4(withoutZone);
  if (ipv4 !== null) {
    return isBlockedIpv4Uint32(ipv4);
  }

  const groups = parseIpv6Groups(withoutZone);
  if (groups === null) {
    return true;
  }

  const allZeroPrefix6 =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0;

  // :: (unspecified) and ::1 (loopback)
  if (allZeroPrefix6 && groups[6] === 0 && (groups[7] === 0 || groups[7] === 1)) {
    return true;
  }

  // IPv4-compatible ::/96
  if (allZeroPrefix6) {
    const embeddedIpv4 = (((groups[6] << 16) | groups[7]) >>> 0);
    return isBlockedIpv4Uint32(embeddedIpv4);
  }

  // ::ffff:0:0/96 IPv4-mapped IPv6
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    const mappedIpv4 = (((groups[6] << 16) | groups[7]) >>> 0);
    return isBlockedIpv4Uint32(mappedIpv4);
  }

  // fc00::/7 (Unique Local Addresses)
  if ((groups[0] & 0xfe00) === 0xfc00) {
    return true;
  }

  // fe80::/10 (Link-local)
  if ((groups[0] & 0xffc0) === 0xfe80) {
    return true;
  }

  // ff00::/8 (Multicast)
  if ((groups[0] & 0xff00) === 0xff00) {
    return true;
  }

  return false;
}

function isBlockedHostname(host: string): boolean {
  const normalized = host.toLowerCase().replace(/\.+$/, "");
  return (
    normalized === "localhost" ||
    normalized.endsWith(".localhost") ||
    normalized.endsWith(".local") ||
    normalized.endsWith(".internal")
  );
}

async function defaultDnsLookup(host: string): Promise<string[]> {
  const records = await lookup(host, { all: true, verbatim: true });
  return records.map((record) => record.address);
}

export async function validateOutboundUrl(
  rawUrl: string,
  options?: ValidateOutboundUrlOptions,
): Promise<string> {
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new EgressBlockedError(
      "Outbound URL must be a valid http:// or https:// URL",
      rawUrl,
      "Malformed URL",
      400,
    );
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new EgressBlockedError(
      `Unsupported outbound protocol: ${parsed.protocol}`,
      rawUrl,
      "Only http:// and https:// URLs are allowed",
      400,
    );
  }

  const mode = resolveEgressMode(options?.egressMode);
  if (mode === "permissive") {
    return parsed.toString();
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, "");
  const hostWithoutZone = host.split("%")[0];

  if (
    net.isIP(hostWithoutZone) !== 0 ||
    parseIpv4(hostWithoutZone) !== null ||
    parseIpv6Groups(hostWithoutZone) !== null
  ) {
    if (isBlockedIp(host)) {
      throw new EgressBlockedError(
        `Outbound target IP ${host} is blocked in strict egress mode`,
        parsed.toString(),
        `Blocked IP address: ${host}`,
        403,
      );
    }
    return parsed.toString();
  }

  if (isBlockedHostname(host)) {
    throw new EgressBlockedError(
      `Outbound hostname ${host} is blocked in strict egress mode`,
      parsed.toString(),
      `Blocked internal hostname: ${host}`,
      403,
    );
  }

  const dnsLookup = options?.dnsLookup ?? defaultDnsLookup;
  const normalizedHost = host.replace(/\.+$/, "");
  let resolvedIps: string[];
  try {
    resolvedIps = await dnsLookup(normalizedHost);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new EgressBlockedError(
      `DNS lookup failed for outbound host ${normalizedHost}: ${detail}`,
      parsed.toString(),
      `DNS lookup failed: ${detail}`,
      403,
    );
  }

  if (!Array.isArray(resolvedIps) || resolvedIps.length === 0) {
    throw new EgressBlockedError(
      `DNS lookup returned no IP addresses for ${normalizedHost}`,
      parsed.toString(),
      "DNS lookup returned no addresses",
      403,
    );
  }

  for (const ip of resolvedIps) {
    if (isBlockedIp(ip)) {
      throw new EgressBlockedError(
        `Outbound host ${normalizedHost} resolved to blocked IP ${ip}`,
        parsed.toString(),
        `Blocked resolved IP: ${ip}`,
        403,
      );
    }
  }

  return parsed.toString();
}

export async function safeOutboundFetch(
  url: string,
  init?: RequestInit,
  options?: SafeOutboundFetchOptions,
): Promise<Response> {
  const mode = resolveEgressMode(options?.egressMode);
  const validatedUrl = await validateOutboundUrl(url, options);
  const fetcher = options?.fetcher ?? fetch;

  const requestInit: RequestInit =
    mode === "strict"
      ? {
          ...init,
          redirect: "manual",
        }
      : {
          ...init,
        };

  const response = await fetcher(validatedUrl, requestInit);

  if (mode === "strict" && response.status >= 300 && response.status < 400) {
    await response.body?.cancel().catch(() => {});
    const location = response.headers.get("location");
    throw new EgressBlockedError(
      `Outbound redirect (HTTP ${response.status}${location ? ` -> ${location}` : ""}) is blocked in strict egress mode`,
      validatedUrl,
      "HTTP redirects are blocked in strict egress mode",
      403,
    );
  }

  return response;
}
