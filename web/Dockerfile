FROM --platform=$BUILDPLATFORM node:22-alpine AS frontend-builder

WORKDIR /build/frontend
COPY web/frontend/package.json web/frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/frontend/ ./
RUN npm run build

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/shared

WORKDIR /app

# Deterministic UID/GID 10001 shared with analyzer and fritzbox-collector for SQLite WAL volume access
RUN groupadd -g 10001 -r xsensemon && useradd -u 10001 -g 10001 -r -s /usr/sbin/nologin xsensemon \
    && mkdir -p /app/data /app/data/certs /app/runtime /app/static /app/config/vector /app/analyzer_state /app/internal_auth /app/legacy_analyzer_state /app/legacy_fritzbox_state \
    && chown -R 10001:10001 /app

COPY web/requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY shared/runtime_store/ ./shared/runtime_store/
COPY analyzer/src/ ./src/
COPY web/backend/ ./backend/
COPY config/vector/vector.yaml ./config/vector/vector.yaml
COPY --from=frontend-builder /build/frontend/dist/ ./static/
RUN chown -R 10001:10001 /app

USER 10001:10001

EXPOSE 8080 8443 8081

HEALTHCHECK --interval=15s --timeout=5s --retries=5 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3).read()"]

ENTRYPOINT ["python", "-m", "backend.server"]
