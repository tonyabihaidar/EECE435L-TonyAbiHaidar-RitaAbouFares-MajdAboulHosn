# Service 9 - Security Playbook and Response (Majd Aboul Hosn)
#
# Build from the repository root (the service needs the shared app/common runtime):
#   docker build -f app/services/playbooks/Dockerfile -t majd/playbooks-service:2.0 .
# Run (secrets and dependency URLs come from the environment, never from the image):
#   docker run -d --name majd-playbooks -p 8006:5006 --env-file docker/majd/majd.env \
#       -v majd-data:/data majd/playbooks-service:2.0
FROM python:3.13-slim

LABEL org.opencontainers.image.title="majd-playbooks-service" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.authors="Majd Aboul Hosn" \
      org.opencontainers.image.description="Service 9: Security Playbook and Response REST API (EECE 435L Sprint 2)"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PLAYBOOKS_DATABASE=/data/security.db \
    PLAYBOOKS_AUDIT_OUTBOX=/data/majd-playbooks-audit.db \
    PLAYBOOKS_NOTIFICATION_OUTBOX=/data/majd-playbooks-notifications.db

WORKDIR /srv

# Dependencies first, so code changes do not reinstall them.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn==23.0.0

# Only the shared runtime this service imports, plus the service itself.
COPY app/__init__.py app/
COPY app/common/__init__.py app/common/errors.py app/common/service_runtime.py \
     app/common/notification_delivery.py app/common/majd_errors.py app/common/majd_health.py \
     app/common/majd_breaker.py app/common/majd_paging.py app/common/
COPY app/database/__init__.py app/database/connection.py app/database/
COPY app/services/__init__.py app/services/
COPY app/services/playbooks/ app/services/playbooks/

# Unprivileged user; /data is created here so a new named volume inherits its owner.
RUN useradd --system --uid 10001 --no-create-home majd \
    && mkdir /data && chown majd /data
USER majd
VOLUME ["/data"]

EXPOSE 5006
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5006/MajdAboulHosn/playbooks/health', timeout=2)"]

# One worker process keeps a single circuit-breaker state; threads serve requests concurrently.
CMD ["gunicorn", "--bind", "0.0.0.0:5006", "--workers", "1", "--threads", "8", "--timeout", "30", \
     "--access-logfile", "-", "app.services.playbooks:create_app()"]
