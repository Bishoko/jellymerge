# Multi-arch hardened single-container image for Jellymerge (amd64 & arm64)
FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml ./
COPY jellymerge ./jellymerge
RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim AS runtime

ARG JELLYMERGE_BUILD=local
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    JELLYMERGE_DATA_DIR=/data \
    JELLYMERGE_STRM_DIR=/strm \
    JELLYMERGE_PORT=1816 \
    JELLYMERGE_BUILD=${JELLYMERGE_BUILD}

# Create unprivileged user (no root runtime, no Docker socket)
RUN groupadd -g 10001 jellymerge && \
    useradd -u 10001 -g 10001 -d /app -s /sbin/nologin jellymerge && \
    mkdir -p /data /strm /media /app && \
    chown -R 10001:10001 /data /strm /app

COPY --from=builder /install /usr/local
WORKDIR /app

USER 10001:10001
EXPOSE 1816

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:1816/api/health', timeout=3)" || exit 1

CMD ["uvicorn", "jellymerge.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "1816", "--proxy-headers"]
