# Dependencies of Services 7-9 for the local Compose stack (Majd Aboul Hosn).
#
# Services 7, 8 and 9 need Identity (tokens and the internal user lookup),
# Assets (Service 7 asset checks, recommendations) and Audit (security events).
# Those services belong to teammates; this generic image runs any of them by
# module name so the stack can start without their own Dockerfiles. It also
# runs the one-off database setup job.
#
#   docker build -f docker/majd/dependency.Dockerfile -t majd/dependency-runtime:2.0 .
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn==23.0.0
COPY app/ app/
COPY docker/majd/init.sh /usr/local/bin/majd-init
RUN sed -i 's/\r$//' /usr/local/bin/majd-init && chmod 755 /usr/local/bin/majd-init \
    && useradd --system --uid 10001 --no-create-home majd && mkdir /data && chown majd /data
USER majd
VOLUME ["/data"]

# APP_MODULE (e.g. "app:create_app()") and PORT are set per container in compose.yaml.
ENV APP_MODULE="app:create_app()" PORT=5000
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
    CMD ["python", "-c", "import os, socket; socket.create_connection(('127.0.0.1', int(os.environ['PORT'])), 2).close()"]
CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${PORT} --workers 1 --threads 8 --access-logfile - \"${APP_MODULE}\""]
