# syntax=docker/dockerfile:1

# ==============================================================================
# Stage 1: Build wheels for astrbot-deadman[all] (cryptography, PyNaCl, PyYAML)
# ==============================================================================
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

COPY pyproject.toml README.md LICENSE THIRD_PARTY_NOTICES.md ./
COPY src ./src

RUN python -m pip install --upgrade pip setuptools wheel \
    && python -m pip wheel --wheel-dir /wheels ".[all]"


# ==============================================================================
# Stage 2: Minimal non-root runtime image
# ==============================================================================
FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="astrbot-deadman" \
      org.opencontainers.image.description="Cross-platform dead-man's switch engine with pluggable privacy-sanitized archive adapters" \
      org.opencontainers.image.source="https://github.com/JosephTian876/astrbot-deadman" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    ASTRBOT_DEADMAN_STATE_DIR=/app/state \
    ASTRBOT_DEADMAN_OUTPUT_DIR=/app/output \
    ASTRBOT_DEADMAN_WEB_BIND_HOST=0.0.0.0 \
    ASTRBOT_DEADMAN_WEB_PORT=18972

RUN groupadd --gid 10001 deadman \
    && useradd --uid 10001 --gid deadman --home-dir /app --shell /usr/sbin/nologin --create-home deadman \
    && mkdir -p /app/state /app/output /astrbot-data \
    && chown -R deadman:deadman /app

COPY --from=builder /wheels /wheels
RUN python -m pip install --no-index --find-links=/wheels "astrbot-deadman[all]" \
    && rm -rf /wheels

WORKDIR /app
USER deadman

EXPOSE 18972

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:18972/api/health', timeout=3)"]

ENTRYPOINT ["astrbot-deadman"]
CMD ["daemon", "--with-console", "--host", "0.0.0.0", "--port", "18972"]
