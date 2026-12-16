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

## Status page

```
RUNS_DIR=/work/runs PUBLIC_BASE_URL= uvicorn --factory sitewatch.web:app
```

`PUBLIC_BASE_URL` and `REPLAY_BASE_URL` are optional. When set, the app and the replay run on separate hosts (replayed pages must not share an origin with the app). When both are empty everything is served on one host, for local use.

Set `REQUIRE_ACCESS_JWT=1`, `CF_ACCESS_TEAM_DOMAIN` (for example `myteam.cloudflareaccess.com`), `CF_ACCESS_AUD` and `FORM_SECRET` in production: every request except `GET /healthz` then needs a valid Cloudflare Access JWT. "Archive now" (`POST /archive`) creates a Job from the `archive` CronJob in namespace `sitewatch`, so the pod's service account needs `get` on that CronJob and `list`/`create`/`get` on Jobs. Outside single-host mode it only works with Access enabled.

### Vendored replayweb.page 2.5.8

`src/sitewatch/static/replay/ui.js` and `sw.js` come from the npm package
`replaywebpage@2.5.8` (`https://cdn.jsdelivr.net/npm/replaywebpage@2.5.8/`).

```
a3d0c2b52c454bd8b02b6210ea5dd4e9c12ba00939a47891dbc946c09c89f92c  ui.js
db8f3a37d1b528fec6b97fc9517b7b3ba97195f5f87ef6ebefbe29caf4a126cf  sw.js
```
