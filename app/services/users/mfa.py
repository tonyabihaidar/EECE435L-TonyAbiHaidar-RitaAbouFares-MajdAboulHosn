"""TOTP multi-factor authentication (Sprint 2 professional enhancement).

Administrators enroll an authenticator app (RFC 6238 TOTP, 6 digits, 30 s).
Once enabled, MFA is enforced in two places:

* **Login** - a correct password only yields a short-lived ``mfa_token``; the
  bearer session is issued after ``POST /login/mfa`` with a valid code.
* **Deleting a user** - the administrator must also send a fresh code in the
  ``X-MFA-Code`` header (step-up authentication for a destructive action).

A code can be used once: the accepted time step is stored and older or equal
steps are rejected, so an intercepted code cannot be replayed.
"""
import hashlib
import hmac
import os
import re
import secrets
import time
from datetime import datetime, timedelta, timezone

import pyotp
from flask import current_app, has_app_context

from app.common.errors import ApiError
from app.database.connection import get_db

ISSUER = "SecurityIncidentSystem"
STEP_SECONDS = 30
VALID_WINDOW = 1  # Accept the previous/next 30 s step to tolerate clock drift.
CHALLENGE_TTL = timedelta(minutes=5)
MAX_CHALLENGE_ATTEMPTS = 5
CODE_FORMAT = re.compile(r"[0-9]{6}")


def _hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _now():
    return datetime.now(timezone.utc)


class MfaRepository:
    """SQL for the ``user_mfa`` and ``mfa_challenges`` tables."""

    def __init__(self, db=None):
        self.db = db if db is not None else get_db()

    def get(self, user_id):
        return self.db.execute("SELECT * FROM user_mfa WHERE user_id=?", (user_id,)).fetchone()

    def save_pending(self, user_id, secret):
        """Create or restart an unconfirmed enrollment."""
        self.db.execute(
            """INSERT INTO user_mfa(user_id, secret, enabled) VALUES(?, ?, 0)
               ON CONFLICT(user_id) DO UPDATE SET secret=excluded.secret, enabled=0,
               last_used_step=NULL, enabled_at=NULL,
               created_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')""",
            (user_id, secret))
        self.db.commit()

    def consume_step(self, user_id, step, enable=False):
        """Atomically record ``step`` as used; ``False`` means it was a replay."""
        extra = ", enabled=1, enabled_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')" if enable else ""
        cursor = self.db.execute(
            f"""UPDATE user_mfa SET last_used_step=?{extra}
                WHERE user_id=? AND (last_used_step IS NULL OR last_used_step < ?)""",
            (step, user_id, step))
        self.db.commit()
        return cursor.rowcount == 1

    def delete(self, user_id):
        self.db.execute("DELETE FROM user_mfa WHERE user_id=?", (user_id,))
        self.db.commit()

    def create_challenge(self, user_id, token, expires_at):
        self.db.execute("INSERT INTO mfa_challenges(user_id, token_hash, expires_at) VALUES(?,?,?)",
                        (user_id, _hash(token), expires_at))
        self.db.commit()

    def challenge(self, token):
        return self.db.execute("SELECT * FROM mfa_challenges WHERE token_hash=?",
                               (_hash(token),)).fetchone()

    def count_attempt(self, challenge_id):
        self.db.execute("UPDATE mfa_challenges SET attempts=attempts+1 WHERE id=?", (challenge_id,))
        self.db.commit()

    def delete_challenge(self, challenge_id):
        self.db.execute("DELETE FROM mfa_challenges WHERE id=?", (challenge_id,))
        self.db.commit()

    def purge_expired_challenges(self):
        self.db.execute("DELETE FROM mfa_challenges WHERE expires_at<=?", (_now().isoformat(),))
        self.db.commit()


class MfaService:
    """Enrollment, verification and enforcement rules for TOTP MFA.

    :param repo: Optional repository (defaults to the request connection).
    :param clock: Callable returning the current UNIX time; injectable for tests.
    """

    def __init__(self, repo=None, clock=None):
        self.repo = repo if repo is not None else MfaRepository()
        self.clock = clock or time.time

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _code(value, field="code"):
        if not isinstance(value, str) or not CODE_FORMAT.fullmatch(value.strip()):
            raise ApiError(400, f"{field} must be a 6-digit string")
        return value.strip()

    def matching_step(self, secret, code):
        """Return the TOTP time step that ``code`` belongs to, or ``None``."""
        totp = pyotp.TOTP(secret, interval=STEP_SECONDS)
        now = self.clock()
        for offset in range(-VALID_WINDOW, VALID_WINDOW + 1):
            moment = now + offset * STEP_SECONDS
            if hmac.compare_digest(totp.at(moment), code):
                return int(moment // STEP_SECONDS)
        return None

    def _verify_enabled(self, user_id, code):
        """Check ``code`` for an enabled factor and burn its time step."""
        record = self.repo.get(user_id)
        if record is None or not record["enabled"]:
            raise ApiError(403, "MFA is not enabled for this account")
        step = self.matching_step(record["secret"], code)
        if step is None:
            raise ApiError(401, "Invalid MFA code")
        if not self.repo.consume_step(user_id, step):
            raise ApiError(401, "MFA code already used; wait for the next code")

    def is_enabled(self, user_id):
        record = self.repo.get(user_id)
        return record is not None and bool(record["enabled"])

    # -- enrollment --------------------------------------------------------
    def enroll(self, actor):
        """Start (or restart) enrollment and return the shared secret once."""
        if self.is_enabled(actor["id"]):
            raise ApiError(409, "MFA is already enabled; disable it before enrolling again")
        secret = pyotp.random_base32()
        self.repo.save_pending(actor["id"], secret)
        uri = pyotp.TOTP(secret, interval=STEP_SECONDS).provisioning_uri(
            name=actor["username"], issuer_name=ISSUER)
        return {"enabled": False, "secret": secret, "otpauth_uri": uri,
                "message": "Add the secret to an authenticator app, then confirm with POST /mfa/verify"}

    def confirm(self, actor, data):
        """Enable MFA after the first valid code proves the app is set up."""
        if not isinstance(data, dict):
            raise ApiError(400, "JSON object required")
        code = self._code(data.get("code"))
        record = self.repo.get(actor["id"])
        if record is None:
            raise ApiError(404, "No MFA enrollment in progress; call POST /mfa/enroll first")
        if record["enabled"]:
            raise ApiError(409, "MFA is already enabled")
        step = self.matching_step(record["secret"], code)
        if step is None:
            raise ApiError(401, "Invalid MFA code")
        if not self.repo.consume_step(actor["id"], step, enable=True):
            raise ApiError(401, "MFA code already used; wait for the next code")
        return {"enabled": True, "message": "MFA enabled"}

    def status(self, actor):
        record = self.repo.get(actor["id"])
        return {"user_id": actor["id"], "enabled": bool(record and record["enabled"]),
                "pending_enrollment": bool(record and not record["enabled"]),
                "enabled_at": record["enabled_at"] if record else None}

    def disable(self, actor, data):
        """Turn MFA off; requires a current code so a stolen session cannot do it."""
        if not isinstance(data, dict):
            raise ApiError(400, "JSON object required")
        code = self._code(data.get("code"))
        self._verify_enabled(actor["id"], code)
        self.repo.delete(actor["id"])
        return {"enabled": False, "message": "MFA disabled"}

    # -- enforcement -------------------------------------------------------
    def start_login_challenge(self, user_id):
        """Return a one-time token that must be paired with a TOTP code."""
        self.repo.purge_expired_challenges()
        token = secrets.token_urlsafe(32)
        expires_at = (_now() + CHALLENGE_TTL).isoformat()
        self.repo.create_challenge(user_id, token, expires_at)
        return token, expires_at

    def complete_login_challenge(self, data):
        """Validate ``mfa_token`` + ``code``; return the user id on success."""
        if not isinstance(data, dict):
            raise ApiError(400, "JSON object required")
        token = data.get("mfa_token")
        if not isinstance(token, str) or not token.strip():
            raise ApiError(400, "mfa_token is required")
        code = self._code(data.get("code"))
        challenge = self.repo.challenge(token.strip())
        if challenge is None or challenge["expires_at"] <= _now().isoformat():
            raise ApiError(401, "MFA challenge is invalid or expired; log in again")
        if challenge["attempts"] >= MAX_CHALLENGE_ATTEMPTS:
            self.repo.delete_challenge(challenge["id"])
            raise ApiError(401, "Too many invalid MFA codes; log in again")
        try:
            self._verify_enabled(challenge["user_id"], code)
        except ApiError:
            self.repo.count_attempt(challenge["id"])
            raise
        self.repo.delete_challenge(challenge["id"])
        return challenge["user_id"]

    def require_step_up(self, actor, code):
        """Enforce a fresh code for a sensitive administrator action."""
        if not step_up_enforced():
            return
        if not self.is_enabled(actor["id"]):
            raise ApiError(403, "Enable MFA on your account before performing this action")
        if code is None or not str(code).strip():
            raise ApiError(401, "MFA code required in the X-MFA-Code header")
        self._verify_enabled(actor["id"], self._code(code, "X-MFA-Code"))


def step_up_enforced():
    """``MFA_ENFORCE_USER_DELETE`` (default true) turns delete step-up on/off."""
    if has_app_context() and "MFA_ENFORCE_USER_DELETE" in current_app.config:
        return bool(current_app.config["MFA_ENFORCE_USER_DELETE"])
    return os.getenv("MFA_ENFORCE_USER_DELETE", "true").strip().lower() != "false"
