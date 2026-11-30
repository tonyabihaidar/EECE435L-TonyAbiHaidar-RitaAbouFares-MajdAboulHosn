# Service 8 - Notification and Alert Management (Majd Aboul Hosn)
#
# Build from the repository root (the service needs the shared app/common runtime):
#   docker build -f app/services/notifications/Dockerfile -t majd/notifications-service:2.0 .
# Run (secrets and dependency URLs come from the environment, never from the image):
#   docker run -d --name majd-notifications -p 8005:5005 --env-file docker/majd/majd.env \
#       -v majd-data:/data majd/notifications-service:2.0
FROM python:3.13-slim

LABEL org.opencontainers.image.title="majd-notifications-service" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.authors="Majd Aboul Hosn" \
      org.opencontainers.image.description="Service 8: Notification and Alert Management REST API (EECE 435L Sprint 2)"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NOTIFICATIONS_DATABASE=/data/security.db \
    NOTIFICATIONS_AUDIT_OUTBOX=/data/majd-notifications-audit.db \
    NOTIFICATIONS_NOTIFICATION_OUTBOX=/data/majd-notifications-notifications.db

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
COPY app/services/notifications/ app/services/notifications/

# Unprivileged user; /data is created here so a new named volume inherits its owner.
RUN useradd --system --uid 10001 --no-create-home majd \
    && mkdir /data && chown majd /data
USER majd
VOLUME ["/data"]

EXPOSE 5005
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5005/MajdAboulHosn/notifications/health', timeout=2)"]

# One worker process keeps a single circuit-breaker state; threads serve requests concurrently.
CMD ["gunicorn", "--bind", "0.0.0.0:5005", "--workers", "1", "--threads", "8", "--timeout", "30", \
     "--access-logfile", "-", "app.services.notifications:create_app()"]
