# Research dashboard (optional, local only)

A read-only view over the XEIRAN research database and the adapter health
report. The CLI (`hunt.sh`, `integrations/xeiran/bbx.py`) remains the
primary interface; the dashboard changes nothing and runs nothing.

## Run it

```bash
BBH_DASH_TOKEN='<a long random value>' python3 dashboard/server.py
# then open http://127.0.0.1:8770 and enter the token
```

API clients send the token as `X-Dash-Token: <value>` or
`Authorization: Bearer <value>`. Endpoints: `/api/summary`, `/api/tasks`,
`/api/findings`, `/api/coverage`, `/api/tools`.

## Security model — and its limits

- **Binds 127.0.0.1 only.** There is no supported way to expose it; do not
  put it behind a tunnel or proxy you do not fully control.
- **Single shared token**, compared in constant time. The browser flow
  exchanges it once at `/login` for an `HttpOnly; SameSite=Strict` cookie
  whose value is an HMAC of the token, never the token itself. The server
  refuses to start with a token shorter than 12 characters.
- **Read-only.** The database is opened with SQLite `mode=ro`; the server
  has no write or execution endpoints at all.
- **Column whitelist.** Only the columns in `WHITELIST` in `server.py` can
  be rendered. Finding notes, evidence paths, task checkpoints and any
  credential-shaped data never leave the database through this server —
  `tests/unit/test_dashboard.py` seeds a marker value in a non-whitelisted
  column and proves it appears in no response.
- **No TLS.** Traffic is plaintext on loopback, which is the entire
  threat model. Anyone who can read your loopback traffic or use your
  unlocked session already has more than this dashboard shows.
- **Anyone with the token sees the whole whitelist.** There are no
  per-user accounts and no audit log. Treat the token like a password.

## Tests

`tests/unit/test_dashboard.py` builds a throwaway database with the real
schema, seeds it, starts the server on a scratch port and checks the auth
behaviour, the JSON endpoints, the rendered page and the whitelist.
