# Service 3 - Incident Management (Tony Abi Haidar)
#
# Build from the repository root (the service needs the shared app/ runtime):
#   docker build -f app/services/incidents/Dockerfile -t tony/incidents-service:2.0 .
# Run (secrets and dependency URLs come from the environment, never from the image):
#   docker run -d --name tony-incidents --network security-net -p 8008:5008 \
#       --env-file docker/team.env -e IDENTITY_URL=http://identity:5000/RitaAbouFares/identity \
#       -e ASSETS_API_URL=http://assets:5007/TonyAbiHaidar/assets -v security-data:/data \
#       tony/incidents-service:2.0
FROM python:3.13-slim

LABEL org.opencontainers.image.title="tony-incidents-service" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.authors="Tony Abi Haidar" \
      org.opencontainers.image.description="Service 3: Incident Management REST API (EECE 435L Sprint 2)"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    INCIDENTS_DATABASE=/data/security.db \
    INCIDENTS_AUDIT_OUTBOX=/data/incidents-audit.db \
    INCIDENTS_NOTIFICATION_OUTBOX=/data/incidents-notifications.db

WORKDIR /srv

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn==23.0.0

# Incidents also loads Majd's notification hooks, which import the users repository module.
COPY app/__init__.py app/
COPY app/common/__init__.py app/common/errors.py app/common/service_runtime.py \
     app/common/notification_delivery.py app/common/tony_errors.py \
     app/common/majd_identity_integration.py app/common/
COPY app/database/__init__.py app/database/connection.py app/database/schema.sql app/database/
COPY app/services/__init__.py app/services/
COPY app/services/users/__init__.py app/services/users/repository.py app/services/users/
COPY app/services/incidents/ app/services/incidents/

RUN useradd --system --uid 10001 --no-create-home appuser \
    && mkdir /data && chown appuser /data
USER appuser
VOLUME ["/data"]

EXPOSE 5008
# Liveness: an unauthenticated request is rejected locally (401) without calling identity.
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request as u, urllib.error as e\ntry:\n    u.urlopen('http://127.0.0.1:5008/TonyAbiHaidar/incidents', timeout=2)\nexcept e.HTTPError as x:\n    sys.exit(0 if x.code == 401 else 1)\nexcept Exception:\n    sys.exit(1)"]

CMD ["gunicorn", "--bind", "0.0.0.0:5008", "--workers", "1", "--threads", "8", "--timeout", "30", \
     "--access-logfile", "-", "app.services.incidents:create_app()"]
