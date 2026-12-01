# Service 2 - Asset Management (Tony Abi Haidar)
#
# Build from the repository root (the service needs the shared app/ runtime):
#   docker build -f app/services/assets/Dockerfile -t tony/assets-service:2.0 .
# Run (secrets and dependency URLs come from the environment, never from the image):
#   docker run -d --name tony-assets --network security-net -p 8007:5007 \
#       --env-file docker/team.env -e IDENTITY_URL=http://identity:5000/RitaAbouFares/identity \
#       -v security-data:/data tony/assets-service:2.0
FROM python:3.13-slim

LABEL org.opencontainers.image.title="tony-assets-service" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.authors="Tony Abi Haidar" \
      org.opencontainers.image.description="Service 2: Asset Management REST API with a TTL read cache (EECE 435L Sprint 2)"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ASSETS_DATABASE=/data/security.db \
    ASSETS_AUDIT_OUTBOX=/data/assets-audit.db \
    ASSETS_NOTIFICATION_OUTBOX=/data/assets-notifications.db

WORKDIR /srv

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn==23.0.0

COPY app/__init__.py app/
COPY app/common/__init__.py app/common/errors.py app/common/service_runtime.py \
     app/common/notification_delivery.py app/common/tony_errors.py app/common/
COPY app/database/__init__.py app/database/connection.py app/database/schema.sql app/database/
COPY app/services/__init__.py app/services/
COPY app/services/assets/ app/services/assets/

RUN useradd --system --uid 10001 --no-create-home appuser \
    && mkdir /data && chown appuser /data
USER appuser
VOLUME ["/data"]

EXPOSE 5007
# Liveness: an unauthenticated request is rejected locally (401) without calling identity.
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request as u, urllib.error as e\ntry:\n    u.urlopen('http://127.0.0.1:5007/TonyAbiHaidar/assets', timeout=2)\nexcept e.HTTPError as x:\n    sys.exit(0 if x.code == 401 else 1)\nexcept Exception:\n    sys.exit(1)"]

# One worker process keeps a single read cache; threads serve requests concurrently.
CMD ["gunicorn", "--bind", "0.0.0.0:5007", "--workers", "1", "--threads", "8", "--timeout", "30", \
     "--access-logfile", "-", "app.services.assets:create_app()"]
