# One image: the React app is built, then served by the FastAPI server,
# so the UI, the API and the live WebSocket share one origin.

# ── 1. Build the frontend ────────────────────────────────────────────────────
FROM node:20-alpine AS frontend
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# ── 2. Python runtime ────────────────────────────────────────────────────────
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8000

WORKDIR /app
COPY requirements.txt ./
RUN pip install -r requirements.txt

COPY backend/ backend/
COPY simulator/ simulator/
COPY rules/ rules/
COPY samples/ samples/
COPY --from=frontend /build/dist frontend/dist
RUN mkdir -p logs reports uploads \
    && useradd --create-home --uid 1000 siem \
    && chown -R siem:siem /app
USER siem

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import os,urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/api/health', timeout=4)"

# One worker on purpose: the file monitor, the live WebSocket clients and the
# demo attack runner all live in this process's memory.
CMD ["sh", "-c", "uvicorn backend.app.main:app --host 0.0.0.0 --port ${PORT} --proxy-headers --forwarded-allow-ips='*'"]
