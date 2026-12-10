FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

# Create non-root user and state directory
RUN groupadd -r fritzcollector && useradd -r -g fritzcollector fritzcollector \
    && mkdir -p /app/state \
    && chown -R fritzcollector:fritzcollector /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY fritzbox_collector/ ./fritzbox_collector/
RUN chown -R fritzcollector:fritzcollector /app

USER fritzcollector

ENTRYPOINT ["python", "-m", "fritzbox_collector.main"]
