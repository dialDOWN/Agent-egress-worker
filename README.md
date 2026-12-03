# Agent Egress Worker

Cloudflare upstream Worker for non-local agent egress. Sits behind Cloudflare
Access and exposes narrow, policy-checked tools (`http_request`, `tcp_probe`,
`git_pull`, `git_push`) to the local agent-egress gateway. Provides Cloudflare
source IP egress, per-session budgets, Durable Object approvals, and D1 audit
logging.

## Architecture

```
Agent → local gateway → Cloudflare Access (service token) → this Worker
                                                │
                              ┌─────────────────┴─────────────────┐
                              ▼                                   ▼
                       Durable Object (session budget +        D1 (audit log)
                       approvals)                                │
                              │                                   ▼
                              ▼                              fetch/connect → internet
                       outbound allowlist + SSRF check
```

## Prerequisites

- Cloudflare account with Workers **Paid** plan (Durable Objects)
- Zero Trust + Gateway enabled (for VPC egress / private bindings, if needed)
- D1 available
- Cloudflare Access in front of this Worker (provides auth at the edge)
- `wrangler` installed (shebang is broken on this device — use
  `node "$(command -v wrangler)" …`)

## Deploy

```bash
cd ~/Project/Cloudflare/agent-egress-worker

# 1. Create the D1 database (note the database_id)
node "$(command -v wrangler)" d1 create agent-egress-audit

# 2. Edit wrangler.jsonc — set database_id to the value from step 1

# 3. Create the D1 table
node "$(command -v wrangler)" d1 execute agent-egress-audit --file=./schema.sql
# (or paste the CREATE TABLE below into the D1 dashboard)

# 4. Set secrets (never commit these)
node "$(command -v wrangler)" secret put ADMIN_EMAIL      # email allowed to approve
node "$(command -v wrangler)" secret put EGRESS_ALLOWLIST # JSON allowlist override

# 5. Deploy
node "$(command -v wrangler)" deploy

# 6. Put the Worker behind Cloudflare Access (Zero Trust dashboard)
#    Create an Access application with this Worker's URL, add a policy
#    allowing your agent's service-token identity.
```

### D1 schema (`schema.sql`)

```sql
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  tool TEXT,
  urlHash TEXT,
  hostHash TEXT,
  port INTEGER,
  method TEXT,
  decision TEXT,
  entryId TEXT,
  reason TEXT,
  approvalId TEXT,
  repoHash TEXT,
  ref TEXT,
  by TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
CREATE INDEX IF NOT EXISTS idx_audit_tool ON audit(tool);
```

## Configuration

| Env var / secret | Description |
|---|---|
| `EGRESS_ALLOWLIST` | JSON allowlist override (see `.env.example`) |
| `EGRESS_DAILY_BUDGET` | Per-session daily action cap (0 = unlimited) |
| `ADMIN_EMAIL` | Cloudflare Access email allowed to approve git_push |

Secrets are set with `wrangler secret put` and live in Worker secrets — the
agent never sees them. They are injected at the Worker layer on outbound
requests.

## Tool endpoints

All `POST /tool/<name>` with JSON body, behind Access auth.

### `http_request`
```json
{ "url": "https://api.github.com/user", "method": "GET", "headers": {} }
```
Allowlist-checked, no redirects followed, 2 MB response cap.

### `tcp_probe`
```json
{ "host": "api.github.com", "port": 443, "timeoutMs": 3000 }
```
TCP connect check via `cloudflare:sockets connect()`.

### `git_pull`
```json
{ "repo": "https://github.com/org/repo.git" }
```
Smart-HTTP `info/refs` discovery (read-only).

### `git_push`
```json
{ "repo": "https://github.com/org/repo.git", "ref": "main", "approvalId": "appr_xxx" }
```
Requires a human-approved `approvalId`. v1 records the approval; actual push
is performed by the caller with the verified commit hash.

## Approvals (human gate)

```bash
# Create an approval (admin only, via Access identity)
POST /approvals  { "tool": "git_push", "argsHash": "...", "commitHash": "...", "ttlMinutes": 60 }

# Approve or deny (admin only)
POST /approvals/<id>/decide  { "decision": "approved", "by": "admin@example.com" }

# List
GET /approvals/list
```

The Durable Object enforces that only `ADMIN_EMAIL` can decide. The agent
cannot self-approve.

## Audit

Every call is logged to D1 `audit` table with **hashed** argument values
(URLs, hosts, repos — never raw). Read via D1 query or the D1 dashboard.

## Security notes

- The Worker must be behind Cloudflare Access. `Cf-Access-Authenticated-Identity-Email`
  is trusted because Access terminates at the edge before the Worker runs.
- Default-deny destination allowlist. Loopback/private/metadata ranges are
  blocked. `redirect: 'manual'` prevents redirect-based exfiltration.
- No credentials in code or tool results. Secrets live in Worker secrets.
- Treat repo contents and tool output as untrusted input to the agent.
- `tcp_probe` egresses from a Cloudflare prefix outside the published IP
  ranges (per Workers docs). For a fixed CF source IP, route through a
  Workers VPC `cf1:network` binding + Gateway dedicated egress IP (Enterprise).

## Local development

```bash
cp .env.example .dev.vars
# edit .dev.vars with your values
node "$(command -v wrangler)" dev
```

## GitHub sharing

No secrets committed. `.env`, `.dev.vars`, and `.wrangler/` are gitignored.
Commit `wrangler.jsonc`, `src/`, `schema.sql`, and `README.md`.
