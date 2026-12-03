/**
 * SessionStore — Durable Object for per-session state.
 *
 * Holds: daily action budget counter, rate-limit window, approval state
 * (pending/approved/denied) for side-effecting tools like git_push.
 * One DO per session ID. Single-threaded, so no race conditions on budget.
 */

import { DurableObject } from 'cloudflare:workers';

export class SessionStore extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.budgetLimit = env && env.EGRESS_DAILY_BUDGET ? Number(env.EGRESS_DAILY_BUDGET) : 0;
    this.adminEmail = env && env.ADMIN_EMAIL ? String(env.ADMIN_EMAIL) : '';
  }

  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (path === '/budget/check' && method === 'POST') {
      const { sessionId, cost = 1 } = await request.json().catch(() => ({}));
      const now = Date.now();
      const state = await this.ctx.storage.get('state') || { count: 0, day: now };
      // Reset counter on new day (UTC)
      const dayStart = new Date(now).setUTCHours(0, 0, 0, 0);
      if (state.day !== dayStart) { state.count = 0; state.day = dayStart; }
      if (this.budgetLimit > 0 && state.count + cost > this.budgetLimit) {
        await this.ctx.storage.put('state', state);
        return new Response(JSON.stringify({ allowed: false, reason: 'budget_exceeded', count: state.count, limit: this.budgetLimit }), { status: 403, headers: { 'Content-Type': 'application/json' } });
      }
      state.count += cost;
      await this.ctx.storage.put('state', state);
      return new Response(JSON.stringify({ allowed: true, count: state.count, limit: this.budgetLimit }), { headers: { 'Content-Type': 'application/json' } });
    }

    if (path === '/budget/status' && method === 'GET') {
      const state = await this.ctx.storage.get('state') || { count: 0, day: Date.now() };
      return new Response(JSON.stringify({ count: state.count || 0, limit: this.budgetLimit }), { headers: { 'Content-Type': 'application/json' } });
    }

    if (path === '/approvals' && method === 'POST') {
      const { tool, argsHash, commitHash, ttlMinutes } = await request.json().catch(() => ({}));
      const id = 'appr_' + crypto.randomUUID().replace(/-/g, '').slice(0, 12);
      const expiresAt = ttlMinutes ? Date.now() + ttlMinutes * 60000 : null;
      const approvals = await this.ctx.storage.get('approvals') || {};
      approvals[id] = {
        id, tool, argsHash, commitHash, status: 'pending',
        createdAt: new Date().toISOString(), expiresAt: expiresAt ? new Date(expiresAt).toISOString() : null,
        decision: null, decidedAt: null,
      };
      await this.ctx.storage.put('approvals', approvals);
      return new Response(JSON.stringify({ ok: true, id, status: 'pending' }), { headers: { 'Content-Type': 'application/json' } });
    }

    if (path === '/approvals/list' && method === 'GET') {
      const approvals = await this.ctx.storage.get('approvals') || {};
      return new Response(JSON.stringify(Object.values(approvals)), { headers: { 'Content-Type': 'application/json' } });
    }

    const m = /^\/approvals\/([^/]+)\/decide$/.exec(path);
    if (m && method === 'POST') {
      const id = m[1];
      const { decision, by } = await request.json().catch(() => ({}));
      if (!decision || !by) return new Response(JSON.stringify({ error: 'decision_and_by_required' }), { status: 400, headers: { 'Content-Type': 'application/json' } });
      if (by !== this.adminEmail) return new Response(JSON.stringify({ error: 'not_admin' }), { status: 403, headers: { 'Content-Type': 'application/json' } });
      const approvals = await this.ctx.storage.get('approvals') || {};
      const ap = approvals[id];
      if (!ap) return new Response(JSON.stringify({ error: 'approval_not_found' }), { status: 404, headers: { 'Content-Type': 'application/json' } });
      ap.status = decision === 'approved' ? 'approved' : 'denied';
      ap.decision = decision;
      ap.decidedAt = new Date().toISOString();
      await this.ctx.storage.put('approvals', approvals);
      return new Response(JSON.stringify({ ok: true, id, status: ap.status }), { headers: { 'Content-Type': 'application/json' } });
    }

    const m2 = /^\/approvals\/([^/]+)$/.exec(path);
    if (m2 && method === 'GET') {
      const id = m2[1];
      const approvals = await this.ctx.storage.get('approvals') || {};
      return new Response(JSON.stringify(approvals[id] || null), { headers: { 'Content-Type': 'application/json' } });
    }

    return new Response('Not found', { status: 404 });
  }
}
