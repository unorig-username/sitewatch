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
