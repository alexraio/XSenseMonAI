FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/shared

WORKDIR /app

# Deterministic UID/GID 10001 shared with web and analyzer for SQLite WAL volume access
RUN groupadd -g 10001 -r xsensemon && useradd -u 10001 -g 10001 -r -s /usr/sbin/nologin xsensemon \
    && mkdir -p /app/state /app/data /app/internal_auth \
    && chown -R 10001:10001 /app

COPY fritzbox-collector/requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY shared/runtime_store/ ./shared/runtime_store/
COPY fritzbox-collector/fritzbox_collector/ ./fritzbox_collector/
RUN chown -R 10001:10001 /app

USER 10001:10001

ENTRYPOINT ["python", "-m", "fritzbox_collector.main"]
