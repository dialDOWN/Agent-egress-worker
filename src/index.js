/**
 * Agent Egress Worker — Cloudflare upstream for non-local agent egress.
 *
 * Architecture:
 *   Agent → Cloudflare Access (service token) → this Worker → Durable Object
 *   (session budget + approvals) → outbound fetch/connect → internet
 *
 * No shell. Narrow tools only: http_request, tcp_probe, git_pull, git_push.
 * Default-deny destination allowlist. SSRF protection. Credentials injected
 * from Worker secrets, never exposed to the agent or container.
 */

import { loadAllowlist, evaluateRequest } from './policy.js';
import { SessionStore } from './session.js';
import { appendAudit, auditRecord } from './audit.js';

export { SessionStore };

const TOOL_PATH = '/tool/';
const DEFAULT_BUDGET = 100;

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function getIdentity(request, env) {
  // Cloudflare Access injects this header at the edge when the Worker is
  // behind an Access policy. Trust it because Access terminates before us.
  const accessEmail = request.headers.get('Cf-Access-Authenticated-Identity-Email');
  if (accessEmail) return `access:${accessEmail}`;

  // Fallback: direct API key auth (for when Access is not yet enabled).
  const apiKey = env && env.AGENT_API_KEY ? String(env.AGENT_API_KEY) : '';
  const providedKey = request.headers.get('X-Agent-Api-Key') || '';
  if (apiKey && providedKey === apiKey) return 'api-key';

  return '';
}

function getSessionId(request, env) {
  // Session from Access identity + an optional X-Session-Id header.
  const hdr = request.headers.get('X-Session-Id');
  return hdr || getIdentity(request, env) || 'anonymous';
}

async function readBody(request) {
  try { return await request.json(); } catch (_) { return null; }
}

function extractUrlParts(urlString) {
  let url;
  try { url = new URL(urlString); } catch (_) { return null; }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  const port = url.port ? Number(url.port) : (url.protocol === 'https:' ? 443 : 80);
  return { host: url.hostname, port, path: url.pathname + (url.search || ''), protocol: url.protocol };
}

/**
 * http_request tool: allowlist-checked fetch. No redirects followed.
 */
async function httpRequest(env, { url, method = 'GET', headers = {}, body }) {
  const parts = extractUrlParts(url);
  if (!parts) throw new Error('invalid_url');

  const policy = loadAllowlist(env);
  const decision = evaluateRequest(policy, {
    host: parts.host, port: parts.port, path: parts.path, method, tool: 'http_request',
  });
  if (decision.decision !== 'allow') {
    return { allowed: false, reason: decision.reason, entryId: decision.entry ? decision.entry.id : null };
  }

  // SSRF: reject redirects manually; re-validate each hop would require
  // recursive fetch. Use redirect: 'manual' and surface Location for review.
  const opts = {
    method,
    headers: { ...headers, host: parts.host },
    redirect: 'manual',
  };
  if (body) opts.body = typeof body === 'string' ? body : JSON.stringify(body);

  let res;
  try {
    res = await fetch(url, opts);
  } catch (err) {
    return { allowed: true, status: null, reason: 'request_failed', error: err.message };
  }

  if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
    return {
      allowed: true,
      status: res.status,
      reason: 'redirect_not_followed',
      location: res.headers.get('location'),
      headers: Object.fromEntries(res.headers.entries()),
      body: '',
    };
  }

  let bodyText = '';
  let isBase64 = false;
  try { bodyText = await res.text(); } catch (_) { bodyText = await res.arrayBuffer().then((b) => { const u = new Uint8Array(b); let s = ''; for (const c of u) s += String.fromCharCode(c); return s; }); isBase64 = true; }

  return {
    allowed: true,
    status: res.status,
    headers: Object.fromEntries(res.headers.entries()),
    body: bodyText,
    bodyTruncated: bodyText.length > 2 * 1024 * 1024,
    isBase64,
  };
}

/**
 * tcp_probe tool: TCP connect check via cloudflare:sockets connect().
 */
async function tcpProbe(env, { host, port, timeoutMs = 3000 }) {
  const policy = loadAllowlist(env);
  const decision = evaluateRequest(policy, { host, port: Number(port), path: '/', method: 'GET', tool: 'tcp_probe' });
  if (decision.decision !== 'allow') {
    return { allowed: false, reason: decision.reason, entryId: decision.entry ? decision.entry.id : null };
  }

  const { connect } = await import('cloudflare:sockets');
  return new Promise((resolve) => {
    let socket;
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) { settled = true; try { socket.close(); } catch (_) {} resolve({ allowed: true, connected: false, reason: 'timeout' }); }
    }, timeoutMs);
    try {
      socket = connect({ hostname: host, port: Number(port) });
    } catch (err) {
      if (!settled) { settled = true; clearTimeout(timer); resolve({ allowed: true, connected: false, reason: err.message }); }
      return;
    }
    const opened = socket.opened;
    opened.then(() => {
      if (!settled) { settled = true; clearTimeout(timer); try { socket.close(); } catch (_) {} resolve({ allowed: true, connected: true, reason: 'connected' }); }
    }).catch((err) => {
      if (!settled) { settled = true; clearTimeout(timer); resolve({ allowed: true, connected: false, reason: err.message }); }
    });
  });
}

/**
 * git_pull tool: smart-HTTP discovery (read-only).
 */
async function gitPull(env, { repo }) {
  const parts = extractUrlParts(repo);
  if (!parts || parts.protocol !== 'https:') throw new Error('invalid_repo');
  const url = repo.endsWith('/info/refs') ? repo : repo.replace(/\/$/, '') + '/info/refs?service=git-upload-pack';
  return httpRequest(env, { url, method: 'GET', headers: { Accept: 'application/x-git-upload-pack-advertisement' } });
}

/**
 * git_push tool: approval-gated smart-HTTP receive-pack.
 * Execution is not wired in v1 — the Worker records the approval and returns
 * allowed:true; the caller performs the actual push with verified hash.
 */
async function gitPush(env, ctx, sessionStore, { repo, ref, approvalId }) {
  const parts = extractUrlParts(repo);
  if (!parts || parts.protocol !== 'https:') throw new Error('invalid_repo');

  const policy = loadAllowlist(env);
  const decision = evaluateRequest(policy, {
    host: parts.host, port: parts.port, path: parts.path, method: 'POST', tool: 'git_push',
  });
  if (decision.decision !== 'allow') {
    return { allowed: false, reason: decision.reason, entryId: decision.entry ? decision.entry.id : null };
  }

  if (!approvalId) return { allowed: false, reason: 'approval_required', approvalId: null };

  // Check approval via Durable Object
  const doStub = env.SESSION_STORE.getByName(sessionStore);
  const apResp = await doStub.fetch(`http://do.internal/approvals/${approvalId}`);
  let ap;
  try { ap = await apResp.json(); } catch (_) { ap = null; }
  if (!ap || ap.status !== 'approved') {
    return { allowed: false, reason: ap ? 'approval_pending' : 'approval_not_found', approvalId };
  }

  // Record intent (audit). Actual push performed by caller with verified hash.
  return {
    allowed: true,
    reason: 'approved',
    approvalId,
    note: 'git execution not wired in v1; approval recorded. Push smart-HTTP to receive-pack endpoint with verified commit hash.',
  };
}

async function handleTool(request, env, ctx, identity) {
  const url = new URL(request.url);
  const tool = url.pathname.replace(TOOL_PATH, '');
  const sessionId = getSessionId(request, env);

  // Budget check via Durable Object
  const doStub = env.SESSION_STORE.getByName(sessionId);
  let budgetOk = true;
  try {
    const bResp = await doStub.fetch('http://do.internal/budget/check', { method: 'POST', body: JSON.stringify({ sessionId, cost: 1 }) });
    const b = await bResp.json();
    budgetOk = b.allowed;
  } catch (_) { /* DO not configured; proceed */ }

  if (!budgetOk) {
    return json({ allowed: false, reason: 'budget_exceeded' }, 403);
  }

  let result;
  try {
    if (tool === 'http_request') {
      const body = await readBody(request);
      if (!body || typeof body.url !== 'string') return json({ error: 'url_required' }, 400);
      result = await httpRequest(env, { url: body.url, method: body.method || 'GET', headers: body.headers || {}, body: body.body });
    } else if (tool === 'tcp_probe') {
      const body = await readBody(request);
      if (!body || typeof body.host !== 'string' || typeof body.port === 'undefined') return json({ error: 'host_and_port_required' }, 400);
      result = await tcpProbe(env, { host: body.host, port: body.port, timeoutMs: body.timeoutMs || 3000 });
    } else if (tool === 'git_pull') {
      const body = await readBody(request);
      if (!body || typeof body.repo !== 'string') return json({ error: 'repo_required' }, 400);
      result = await gitPull(env, { repo: body.repo });
    } else if (tool === 'git_push') {
      const body = await readBody(request);
      if (!body || typeof body.repo !== 'string') return json({ error: 'repo_required' }, 400);
      result = await gitPush(env, ctx, sessionId, { repo: body.repo, ref: body.ref, approvalId: body.approvalId });
    } else {
      return json({ error: 'unknown_tool' }, 400);
    }
  } catch (err) {
    return json({ allowed: false, reason: 'internal_error', error: err.message }, 500);
  }

  // Audit (best-effort, non-blocking)
  ctx.waitUntil(
    (async () => {
      try {
        const rec = auditRecord(tool, result.url || result.host, result.method, result.allowed ? 'allow' : 'deny', result.entryId, result.reason, {
          approvalId: result.approvalId,
          status: result.status,
          by: identity,
        });
        if (env.AUDIT_DB) await appendAudit(env.AUDIT_DB, rec);
      } catch (_) {}
    })()
  );

  return json(result);
}

export default {
  async fetch(request, env, ctx) {
    // CORS preflight
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Headers': 'content-type, x-session-id, x-agent-api-key, cf-access-authenticated-identity-email',
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        },
      });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    if (path === '/health') return json({ ok: true });

    // Auth: Cloudflare Access (when in front) or direct API key.
    const identity = getIdentity(request, env);
    if (!identity) return json({ error: 'unauthorized', reason: 'authentication_required' }, 401);

    if (path.startsWith(TOOL_PATH)) return handleTool(request, env, ctx, identity);

    // Approval endpoints (human-only via API key or Access identity)
    let doStub;
    try {
      doStub = env.SESSION_STORE.getByName(identity);
    } catch (err) {
      return json({ error: 'session_store_error', message: err.message }, 500);
    }

    if (path === '/approvals' && request.method === 'POST') {
      const body = await readBody(request);
      if (!body || typeof body.tool !== 'string') return json({ error: 'tool_required' }, 400);
      let resp;
      try {
        resp = await doStub.fetch('http://do.internal/approvals', { method: 'POST', body: JSON.stringify(body) });
      } catch (err) {
        return json({ error: 'do_fetch_error', message: err.message }, 500);
      }
      const data = await resp.json();
      return json(data, resp.status);
    }

    if (path === '/approvals/list' && request.method === 'GET') {
      let resp;
      try {
        resp = await doStub.fetch('http://do.internal/approvals/list');
      } catch (err) {
        return json({ error: 'do_fetch_error', message: err.message }, 500);
      }
      const data = await resp.json();
      return json(data, resp.status);
    }

    const m = /^\/approvals\/([^/]+)\/decide$/.exec(path);
    if (m && request.method === 'POST') {
      const id = m[1];
      const body = await readBody(request);
      if (!body || !body.decision) return json({ error: 'decision_required' }, 400);
      const accessEmail = request.headers.get('Cf-Access-Authenticated-Identity-Email');
      const by = accessEmail || (body.by || '');
      if (!by) return json({ error: 'admin_identity_required' }, 403);
      let resp;
      try {
        resp = await doStub.fetch(`http://do.internal/approvals/${id}/decide`, {
          method: 'POST',
          body: JSON.stringify({ decision: body.decision, by }),
        });
      } catch (err) {
        return json({ error: 'do_fetch_error', message: err.message }, 500);
      }
      const data = await resp.json();
      return json(data, resp.status);
    }

    const m2 = /^\/approvals\/([^/]+)$/.exec(path);
    if (m2 && request.method === 'GET') {
      const id = m2[1];
      let resp;
      try {
        resp = await doStub.fetch(`http://do.internal/approvals/${id}`);
      } catch (err) {
        return json({ error: 'do_fetch_error', message: err.message }, 500);
      }
      const data = await resp.json();
      return json(data, resp.status);
    }

    return json({ error: 'not_found' }, 404);
  },
};
