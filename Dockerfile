# syntax=docker/dockerfile:1
# python:3.15.3-slim (multi-arch index) and uv 0.13.17, both pinned by digest.
FROM python:3.15.3-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS builder
COPY --from=ghcr.io/astral-sh/uv:0.13.17@sha256:8378047194bd6f361220fb1a9af9cebb3f348ae967f2c7d5997d47fc3dd64fe9 /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1 UV_PYTHON_DOWNLOADS=0 UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /build
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable
# The ots CLI lives in its own venv so its pins cannot conflict with the app.
# Hash-pinned; regenerate docker/ots-requirements.txt as described in its first line.
COPY docker/ots-requirements.txt /tmp/ots-requirements.txt
RUN uv venv /opt/ots && uv pip install --python /opt/ots/bin/python --compile-bytecode --require-hashes -r /tmp/ots-requirements.txt

FROM python:3.15.3-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
ARG REVISION=unknown
LABEL org.opencontainers.image.source="https://github.com/unorig-username/sitewatch" \
      org.opencontainers.image.description="Watch websites for changes and keep verifiable archives" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.revision="${REVISION}"
# Tradeoff: upgrading makes the image depend on build date beyond the base digest pin, but ships fixes the pinned base lacks;
# re-pin the base digest regularly (dependabot) to shrink the gap.
# Pick up Debian security fixes newer than the pinned base, and drop pip (unused at runtime, vendors a flagged setuptools).
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/* \
    && rm -rf /usr/local/lib/python3.15/site-packages/pip* /usr/local/bin/pip*
RUN groupadd --gid 10001 sitewatch && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin sitewatch
COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /opt/ots /opt/ots
ENV PATH=/opt/venv/bin:/opt/ots/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
WORKDIR /app
USER 10001:10001
ENTRYPOINT ["sitewatch"]
