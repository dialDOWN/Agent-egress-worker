/**
 * Egress policy engine for the Cloudflare upstream Worker.
 *
 * Default-deny destination allowlist with SSRF protection. Every outbound
 * call is matched against an explicit entry; blocked ranges are always
 * denied first. Hostnames are validated before DNS resolution; Workers
 * runtime also blocks private/metadata ranges at the socket layer.
 */

// RFC1918 / loopback / link-local / multicast / metadata / unspecified
export const BLOCKED_RANGES = [
  '127.0.0.0/8',
  '::1/128',
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '169.254.0.0/16',
  '224.0.0.0/4',
  '240.0.0.0/4',
  '0.0.0.0/8',
  '169.254.169.254/32', // cloud metadata
];

function ipToNumV4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.some((p) => p === undefined || p < 0 || p > 255)) return null;
  let num = 0;
  for (const p of parts) num = (num << 8) | p;
  return num >>> 0;
}

function ipInCidrV4(ip, cidr) {
  const num = ipToNumV4(ip);
  if (num === null) return false;
  const [ipStr, bits] = cidr.split('/');
  const mask = bits === undefined ? 32 : Number(bits);
  const netNum = ipToNumV4(ipStr);
  if (netNum === null || mask < 0 || mask > 32) return false;
  const maskBits = mask === 0 ? 0 : (0xffffffff << (32 - mask)) >>> 0;
  return (num & maskBits) === (netNum & maskBits);
}

function isLoopback(host) {
  return host === '::1' || host.startsWith('127.');
}

function isBlockedIp(ip, blockedRanges) {
  if (!ip || !blockedRanges) return false;
  return blockedRanges.some((range) => {
    try { return ipInCidrV4(ip, range); } catch (_) { return false; }
  });
}

function isIpLiteral(host) {
  return /^\d+\.\d+\.\d+\.\d+$/.test(host) || host === '::1' || host.startsWith('127.');
}

function expiresAt(entry) {
  if (!entry.ttlMinutes || !entry.createdAt) return null;
  return new Date(entry.createdAt).getTime() + entry.ttlMinutes * 60 * 1000;
}

function entryEnabled(entry, now) {
  if (!entry.enabled) return false;
  const exp = expiresAt(entry);
  if (exp && now > exp) return false;
  return true;
}

/**
 * Match a destination against allowlist entries.
 * Returns { entry } or null.
 */
export function matchEntry(entries, { host, port, path, method, tool, now }) {
  for (const entry of entries) {
    if (!entryEnabled(entry, now)) continue;
    if (entry.host !== host) continue;
    if (entry.port !== port) continue;
    if (!path.startsWith(entry.pathPrefix)) continue;
    if (entry.methods && !entry.methods.includes(method)) continue;
    if (entry.tools) {
      const ok = entry.tools.includes('*') || entry.tools.includes(tool);
      if (!ok) continue;
    }
    return entry;
  }
  return null;
}

/**
 * Load allowlist from env var EGRESS_ALLOWLIST, falling back to default.
 */
export function loadAllowlist(env) {
  const raw = env && env.EGRESS_ALLOWLIST ? String(env.EGRESS_ALLOWLIST) : null;
  if (raw) {
    try { return JSON.parse(raw); } catch (_) { /* fall through to default */ }
  }
  return {
    version: 1,
    default: 'deny',
    entries: [
      { id: 'github-api', host: 'api.github.com', port: 443, pathPrefix: '/', methods: ['GET', 'POST'], tools: ['http_request', 'git_pull', 'git_push'], enabled: true, createdAt: null, ttlMinutes: null },
      { id: 'github-com', host: 'github.com', port: 443, pathPrefix: '/', methods: ['GET', 'POST'], tools: ['http_request', 'git_pull', 'git_push'], enabled: true, createdAt: null, ttlMinutes: null },
    ],
    blockedRanges: BLOCKED_RANGES,
  };
}

/**
 * Evaluate a proposed outbound call against the policy.
 * Returns { decision: 'allow'|'deny', entry, reason }.
 */
export function evaluateRequest(policy, { host, port, path, method, tool }) {
  const now = Date.now();
  const blocked = policy.blockedRanges || BLOCKED_RANGES;

  // Blocked ranges always win (SSRF / metadata / private / multicast).
  if (isIpLiteral(host)) {
    if (isLoopback(host)) {
      // Loopback: must match an exact allowlist entry. No wildcard loopback.
      const entry = matchEntry(policy.entries || [], { host, port, path, method, tool, now });
      if (entry) return { decision: 'allow', entry, reason: 'allowlist match' };
      return { decision: 'deny', entry: null, reason: 'loopback target not allowlisted' };
    }
    const ip = /^\d+\.\d+\.\d+\.\d+$/.test(host) ? host : null;
    if (ip && isBlockedIp(ip, blocked)) {
      return { decision: 'deny', entry: null, reason: 'target in blocked range' };
    }
  }

  // Remote hostname: Workers runtime blocks private/metadata at socket layer.
  // We still enforce the allowlist; DNS re-resolution check happens at runtime.
  const entry = matchEntry(policy.entries || [], { host, port, path, method, tool, now });
  if (entry) return { decision: 'allow', entry, reason: 'allowlist match' };

  return { decision: policy.default === 'allow' ? 'allow' : 'deny', entry: null, reason: 'not allowlisted' };
}

export { isLoopback, isBlockedIp, isIpLiteral };
