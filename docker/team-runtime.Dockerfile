# Team runtime image for docker-compose.yml (owner: Tony Abi Haidar).
#
# 1. Runs the one-off "setup" job (team-init.sh), which needs every service's
#    init-db command and therefore the whole app/ package.
# 2. Runs Rita's services (threats, audit, reports) by module name until their own
#    Dockerfiles are added; APP_MODULE and PORT are set per container in compose.
#
#   docker build -f docker/team-runtime.Dockerfile -t secsys/team-runtime:2.0 .
FROM python:3.13-slim

LABEL org.opencontainers.image.title="secsys-team-runtime" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.description="Setup job and generic runtime for the EECE 435L security backend"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    APP_MODULE="app:create_app()" PORT=5000

WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn==23.0.0
COPY app/ app/
COPY docker/team-init.sh /usr/local/bin/team-init
# Strip Windows line endings so the script runs even if Git checked it out with CRLF.
RUN sed -i 's/\r$//' /usr/local/bin/team-init && chmod 755 /usr/local/bin/team-init \
    && useradd --system --uid 10001 --no-create-home appuser && mkdir /data && chown appuser /data
USER appuser
VOLUME ["/data"]

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, socket; socket.create_connection(('127.0.0.1', int(os.environ['PORT'])), 2).close()"]
CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${PORT} --workers 1 --threads 8 --timeout 30 --access-logfile - \"${APP_MODULE}\""]
