# sitewatch

Watch websites for changes and keep verifiable archives.

sitewatch reads a [changedetection.io](https://github.com/dgtlmoon/changedetection.io)
instance through its API. It provides a daily archive job, a status page and an
MCP server.

## Development

```
uv sync
uv run pytest
uv run ruff check
```

## Off-site storage

Every run is kept under `/runs`, one WACZ per capture in `/runs/<stamp>/<key>/`. A capture counts as changed when its page-text fingerprint (from `pages.jsonl`) differs from the last kept capture of the same key, or when it has no text. Only a changed capture is kept: it gets a sha256, an OpenTimestamps proof and a `hashes.log` entry, goes to R2 under `runs/<stamp>/<key>/` if its watch is tagged `offsite`, and to the Wayback Machine if it is tagged `wayback` (never on a `no-wayback` host). An unchanged capture has its local WACZ deleted and is recorded as unchanged since the last kept one; a failed crawl is recorded and nothing else. A run with nothing planned leaves no directory.

## Status page

```
RUNS_DIR=/work/runs uv run sitewatch serve
```

`sitewatch serve` is the only supported way to run the app: it turns off proxy headers and sets connection limits. It listens on `127.0.0.1:8080` by default and refuses any other `--host` unless Access is required.

`PUBLIC_BASE_URL` and `REPLAY_BASE_URL` are optional. When set, the app and the replay run on separate hosts (replayed pages must not share an origin with the app). When both are empty everything is served on one host, for local use.

Set `REQUIRE_ACCESS_JWT=1`, `CF_ACCESS_TEAM_DOMAIN` (for example `myteam.cloudflareaccess.com`), `CF_ACCESS_AUD` and `FORM_SECRET` in production: every request except `GET /healthz` then needs a valid Cloudflare Access JWT. "Archive now" (`POST /archive`) creates a Job from the `archive` CronJob in namespace `sitewatch`, so the pod's service account needs `get` on that CronJob and `list`/`create`/`get` on Jobs. Outside single-host mode it only works with Access enabled.

## MCP server

`sitewatch serve --host 0.0.0.0 --port 8080 --require-access-jwt` also serves MCP over Streamable HTTP (stateless, JSON responses, POST only) at `/mcp`. Tools: `list_watches`, `get_watch_history`, `get_diff`, `add_watch`, `list_runs`, `get_run`, `archive_now`, `run_status`.

- `MCP_BASE_URL` (https, its own host) serves only `/mcp` and `/healthz`; the app and replay hosts answer 404 for `/mcp`. It needs `REQUIRE_ACCESS_JWT=1` and its own Access application: set `CF_ACCESS_MCP_AUD` (a comma-separated list, sharing no audience with `CF_ACCESS_AUD`). A missing or wrong JWT gets 401, and an `Origin` other than `MCP_BASE_URL` gets 403.
- In single-host mode leave `MCP_BASE_URL` empty. `/mcp` is then served only to a loopback peer that uses `localhost`, `127.0.0.1` or `[::1]` as the Host, with any `Origin` matching that host and port.
- `archive_now` shares the rate limit and URL rules of "Archive now". `add_watch` has its own limit (10 per user and 30 overall per 10 minutes) and only uses tags that already exist in changedetection. `CD_URL` and `CD_API_KEY` point at changedetection.io; the client is built on first use.

## Archive Job

The archive Job runs `sitewatch plan`, then the Browsertrix crawl, then `sitewatch seal`. The crawl loads hostile third-party pages, so it gets neither changedetection nor `/runs`:

- `sitewatch serve --internal-port 8081` adds a second, cluster-only listener with one route, `GET /internal/targets`, which answers the archive targets as JSON when the `X-Internal-Token` header equals `INTERNAL_TOKEN` (at least 32 characters; the server will not start without it). Every other path on that port is 404 and no app, replay or MCP route is served there. It needs `CD_URL` and `CD_API_KEY`.
- `sitewatch plan` reads targets from `TARGETS_URL` with `INTERNAL_TOKEN` (falling back to `CD_URL`/`CD_API_KEY` only when `TARGETS_URL` is unset, for development). `ARCHIVE_URLS` still overrides both. Every URL must be http or https with a host and no whitespace or control characters; at most 500 targets and a 2 MB reply. Each crawl is capped at 10 GB (`sizeLimit`) and 5400 s (`timeLimit`). It writes `crawl-config.yaml`, `urls.txt` and, for no targets, `EMPTY` to both `/runs/<stamp>/` and `$WORK_DIR/<stamp>/` (default `/work`).
- A watch tagged `no-wayback` in changedetection keeps its whole host, including `www.` and every other subdomain, out of the Wayback Machine, whether or not the watch also has `archive` or `archive-site`, on-demand runs included; an archived watch is still crawled, hashed, timestamped and uploaded. If seal cannot tell which hosts carry the tag (unreadable manifest, or an on-demand run whose target fetch failed), it sends nothing to Wayback for that run. Tagging takes effect from the next run. Matching is by host name only: alias domains and IP addresses of the same site are not covered, and the Wayback Machine follows redirects and loads embedded resources itself, so a non-excluded page that redirects to or embeds an excluded site can still pull it in.
- The crawl reads `/work/<stamp>/crawl-config.yaml` and writes under `/crawl/<stamp>` (`--cwd`), including `crawl.exit`.
- `sitewatch seal` with `CRAWL_DIR` set copies only `collections/<stamp>/<stamp>.wacz` and `pages/pages.jsonl` from `CRAWL_DIR/<stamp>/` into `/runs/<stamp>/` (regular files only: no symlinks, FIFOs or sparse files; at most `SEAL_COPY_CAP_BYTES` per file, default 10 GB; needs the file size plus 1 GB free on `/runs`) and reads `crawl.exit` from there, then hashes and uploads the copies.

### Vendored replayweb.page 2.5.8

`src/sitewatch/static/replay/ui.js` and `sw.js` come from the npm package
`replaywebpage@2.5.8` (`https://cdn.jsdelivr.net/npm/replaywebpage@2.5.8/`).

```
a3d0c2b52c454bd8b02b6210ea5dd4e9c12ba00939a47891dbc946c09c89f92c  ui.js
db8f3a37d1b528fec6b97fc9517b7b3ba97195f5f87ef6ebefbe29caf4a126cf  sw.js
```

## Releases

Pushing a `v*` tag builds and publishes `ghcr.io/unorig-username/sitewatch` for linux/amd64 and linux/arm64, then scans the pushed digest of each arch with Trivy. If the release run fails, do not deploy that tag.
