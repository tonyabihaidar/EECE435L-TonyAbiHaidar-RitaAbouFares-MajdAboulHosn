# Service 1 - Users & Identity (Tony Abi Haidar)
#
# Build from the repository root (the service needs the shared app/ runtime):
#   docker build -f app/services/users/Dockerfile -t tony/users-identity-service:2.0 .
# Run (secrets and dependency URLs come from the environment, never from the image):
#   docker network create security-net
#   docker run -d --name tony-identity --network security-net -p 8000:5000 \
#       --env-file docker/team.env -v security-data:/data tony/users-identity-service:2.0
#
# This process also hosts /RitaAbouFares/identity (token introspection) and
# /MajdAboulHosn/internal, which the other services call.
FROM python:3.13-slim

LABEL org.opencontainers.image.title="tony-users-identity-service" \
      org.opencontainers.image.version="2.0.0" \
      org.opencontainers.image.authors="Tony Abi Haidar" \
      org.opencontainers.image.description="Service 1: Users & Identity REST API with MFA and rate limiting (EECE 435L Sprint 2)"

# Only non-secret defaults live in the image: where data is kept on the volume.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    IDENTITY_DATABASE=/data/security.db \
    IDENTITY_AUDIT_OUTBOX=/data/identity-audit.db \
    IDENTITY_NOTIFICATION_OUTBOX=/data/identity-notifications.db

WORKDIR /srv

# Dependencies first, so code changes do not reinstall them.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn==23.0.0

# Only the shared runtime this service imports, plus the service itself.
COPY app/__init__.py app/
COPY app/common/__init__.py app/common/errors.py app/common/service_runtime.py \
     app/common/notification_delivery.py app/common/tony_errors.py app/common/auth.py \
     app/common/identity_integration.py app/common/majd_identity_integration.py app/common/
COPY app/database/__init__.py app/database/connection.py app/database/schema.sql app/database/
COPY app/services/__init__.py app/services/
COPY app/services/users/ app/services/users/

# Unprivileged user; /data is created here so a new named volume inherits its owner.
RUN useradd --system --uid 10001 --no-create-home appuser \
    && mkdir /data && chown appuser /data
USER appuser
VOLUME ["/data"]

EXPOSE 5000
# Liveness: the introspection route answers 401 without a token when the app is up.
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request as u, urllib.error as e\ntry:\n    u.urlopen('http://127.0.0.1:5000/RitaAbouFares/identity', timeout=2)\nexcept e.HTTPError as x:\n    sys.exit(0 if x.code == 401 else 1)\nexcept Exception:\n    sys.exit(1)"]

# One worker process keeps rate-limit counters in one place; threads serve requests concurrently.
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "8", "--timeout", "30", \
     "--access-logfile", "-", "app:create_app()"]
