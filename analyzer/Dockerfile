FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/shared

WORKDIR /app

# Deterministic UID/GID 10001 shared with web and fritzbox-collector for SQLite WAL volume access
RUN groupadd -g 10001 -r xsensemon && useradd -u 10001 -g 10001 -r -s /usr/sbin/nologin xsensemon \
    && mkdir -p /app/state /app/data /app/internal_auth \
    && chown -R 10001:10001 /app

COPY analyzer/requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY shared/runtime_store/ ./shared/runtime_store/
COPY analyzer/src/ ./src/
RUN chown -R 10001:10001 /app

USER 10001:10001

ENTRYPOINT ["python", "-m", "src.main"]
