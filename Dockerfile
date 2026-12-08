FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml requirements.txt README.md ./
COPY src ./src
COPY knowledge_base ./knowledge_base
COPY public ./public
COPY sql ./sql

RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir --no-deps -e . \
    && useradd --create-home --shell /bin/bash appuser \
    && mkdir -p /app/output \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8082

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8082/health')" || exit 1

CMD ["python3", "-m", "querygate.cli", "serve", "--host", "0.0.0.0", "--port", "8082", "--db", "/app/output/querygate.sqlite"]
