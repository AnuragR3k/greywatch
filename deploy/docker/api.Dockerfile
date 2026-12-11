# Greywatch API (FastAPI + SQLite).
#
# Built by docker-compose.yml from the repository root:
#   docker compose up --build
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Unprivileged runtime user; the database lives on a volume it owns.
RUN groupadd --system --gid 10001 greywatch \
 && useradd --system --uid 10001 --gid greywatch --home-dir /app --shell /usr/sbin/nologin greywatch \
 && mkdir -p /data/backups \
 && chown -R greywatch:greywatch /data \
 && chmod 0700 /data/backups

WORKDIR /app
COPY backend/requirements.txt backend/requirements.txt
RUN pip install -r backend/requirements.txt

COPY backend/app backend/app
# Bundled Sigma rule pack (Greywatch rules + vendored SigmaHQ rules).
COPY rules/sigma rules/sigma
COPY scripts/gw_migrate scripts/gw_db_backup.py scripts/intel_fetch.py scripts/

USER greywatch
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"

# --no-proxy-headers: the API must see the real peer address. Client IPs from
# Caddy are read only via GREYWATCH_TRUSTED_PROXIES (see docker-compose.yml).
CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers"]
