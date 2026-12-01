"""Business rules for Users & Identity Management."""
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from werkzeug.security import check_password_hash, generate_password_hash
from app.common.errors import ApiError
from app.services.users.mfa import MfaRepository, MfaService
from app.services.users.models import User
from app.services.users.repository import UserRepository

EMAIL = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
ROLES = {"Administrator", "Security Analyst", "Regular User", "Auditor"}
STATUSES = {"Active", "Inactive", "Suspended"}


class UserService:
    """Validate user operations and coordinate persistence and authentication.

    :ivar repo: Repository used to persist users and sessions.
    :vartype repo: UserRepository
    """

    def __init__(self, repo=None, mfa=None):
        """Initialize the service with a user repository.

        :param repo: Optional repository used for persistence.
        :type repo: UserRepository or None
        :param mfa: Optional MFA service (defaults to one sharing ``repo``'s connection).
        :type mfa: MfaService or None
        """
        self.repo = repo or UserRepository()
        self.mfa = mfa or MfaService(MfaRepository(self.repo.db))

    @staticmethod
    def _public(row):
        """Convert a database row into a password-free public user mapping.

        :param row: Database row containing user data.
        :type row: sqlite3.Row
        :returns: Public user fields without the password hash.
        :rtype: dict
        """
        return User.from_row(row).to_dict()

    @staticmethod
    def _text(data, key, required=True):
        """Extract and normalize a string field.

        :param data: Mapping containing the field.
        :type data: dict
        :param key: Field name to extract.
        :type key: str
        :param required: Whether blank values are rejected.
        :type required: bool
        :returns: Stripped field value.
        :rtype: str
        :raises ApiError: If the value is not a valid string.
        """
        value = data.get(key)
        if not isinstance(value, str) or (required and not value.strip()):
            raise ApiError(400, f"{key} must be a non-empty string")
        return value.strip()

    def register(self, data, actor=None):
        """Create a user account after validating access and account rules.

        :param data: Registration payload.
        :type data: dict
        :param actor: Authenticated administrator, or ``None`` for public
            regular-user registration.
        :type actor: sqlite3.Row or None
        :returns: The new public user profile.
        :rtype: dict
        :raises ApiError: If validation, authorization, or uniqueness checks
            fail.
        """
        if not isinstance(data, dict):
            raise ApiError(400, "JSON object required")
        full_name = self._text(data, "full_name")
        username = self._text(data, "username")
        email = self._text(data, "email").lower()
        password = self._text(data, "password")
        department = self._text(data, "department")
        if not EMAIL.fullmatch(email):
            raise ApiError(400, "Invalid email format")
        if len(username) < 3 or len(username) > 50:
            raise ApiError(400, "Username must contain 3 to 50 characters")
        if len(password) < 12:
            raise ApiError(400, "Password must have at least 12 characters")
        if actor is None:
            if data.get("role", "Regular User") != "Regular User":
                raise ApiError(403, "Only administrators can assign privileged roles")
            role = "Regular User"
        else:
            if actor["role"] != "Administrator":
                raise ApiError(403, "Only administrators can register other accounts")
            role = data.get("role", "Regular User")
            if role not in ROLES:
                raise ApiError(400, "Invalid role")
        status = data.get("account_status", "Active")
        if actor is None and status != "Active":
            raise ApiError(403, "Only administrators can set account status")
        if status not in {"Active", "Inactive", "Suspended"}:
            raise ApiError(400, "Invalid account status")
        try:
            row = self.repo.create(dict(full_name=full_name, username=username, email=email,
                password_hash=generate_password_hash(password), department=department,
                role=role, account_status=status))
        except sqlite3.IntegrityError:
            raise ApiError(409, "Username or email already exists") from None
        return self._public(row)

    def login(self, data):
        """Authenticate a user and create an eight-hour bearer session.

        :param data: Login payload containing ``identifier`` and ``password``.
        :type data: dict
        :returns: Bearer token, expiration, and public user profile; or, when
            the account has MFA enabled, an ``mfa_token`` challenge instead.
        :rtype: dict
        :raises ApiError: If credentials or account status are invalid.
        """
        if not isinstance(data, dict):
            raise ApiError(400, "JSON object required")
        identifier = data.get("identifier")
        password = data.get("password")
        if not isinstance(identifier, str) or not isinstance(password, str) or not identifier.strip() or not password:
            raise ApiError(400, "identifier and password are required")
        row = (self.repo.get_by_email(identifier.strip()) if "@" in identifier else
               self.repo.get_by_username(identifier.strip()))
        if row is None or not check_password_hash(row["password_hash"], password):
            raise ApiError(401, "Invalid credentials")
        if row["account_status"] != "Active":
            raise ApiError(403, "Account is not active")
        mfa = self.mfa
        if mfa.is_enabled(row["id"]):
            # Sprint 2 MFA: the password alone no longer yields a session.
            mfa_token, expires = mfa.start_login_challenge(row["id"])
            return {"mfa_required": True, "mfa_token": mfa_token, "expires_at": expires,
                    "message": "Submit a 6-digit authenticator code to POST /login/mfa"}
        return self._issue_session(row)

    def complete_mfa_login(self, data):
        """Second login step: exchange ``mfa_token`` + TOTP ``code`` for a session.

        :param data: Payload containing ``mfa_token`` and ``code``.
        :type data: dict
        :returns: Bearer token, expiration, and public user profile.
        :rtype: dict
        :raises ApiError: If the challenge or code is invalid.
        """
        user_id = self.mfa.complete_login_challenge(data)
        row = self.repo.get_by_id(user_id)
        if row is None or row["account_status"] != "Active":
            raise ApiError(403, "Account is not active")
        return self._issue_session(row)

    def _issue_session(self, row):
        """Create an eight-hour bearer session for an authenticated user row."""
        token = secrets.token_urlsafe(32)
        expiration = (datetime.now(timezone.utc) + timedelta(hours=8)).isoformat()
        self.repo.create_session(row["id"], token, expiration)
        self.repo.record_login(row["id"])
        return {"access_token": token, "token_type": "Bearer", "expires_at": expiration,
                "user": self._public(self.repo.get_by_id(row["id"]))}

    def list_users(self):
        """Return all users in public representation.

        :returns: Public profiles for all users.
        :rtype: list[dict]
        """
        return [self._public(row) for row in self.repo.list_all()]

    def get_user(self, username, actor):
        """Return a user profile subject to access permissions.

        :param username: User login name.
        :type username: str
        :param actor: Authenticated requesting user.
        :type actor: sqlite3.Row
        :returns: Public user profile.
        :rtype: dict
        :raises ApiError: If the user is missing or access is denied.
        """
        row = self.repo.get_by_username(username)
        if row is None:
            raise ApiError(404, "User not found")
        if actor["role"] == "Regular User" and actor["id"] != row["id"]:
            raise ApiError(403, "Cannot view another user's profile")
        return self._public(row)

    def update_user(self, user_id, changes, actor):
        """Update permitted profile fields for an authorized user.

        Any user may change their own ``full_name``, ``email`` and ``department``.
        Administrators may additionally assign or change ``role`` (including
        removing a privileged role by setting ``Regular User``) and
        ``account_status`` for other accounts.

        :param user_id: User primary key to update.
        :type user_id: int
        :param changes: New values for permitted profile fields.
        :type changes: dict
        :param actor: Authenticated requesting user.
        :type actor: sqlite3.Row
        :returns: Updated public user profile.
        :rtype: dict
        :raises ApiError: If validation, authorization, or uniqueness checks
            fail.
        """
        row = self.repo.get_by_id(user_id)
        if row is None:
            raise ApiError(404, "User not found")
        if actor["role"] != "Administrator" and actor["id"] != user_id:
            raise ApiError(403, "Cannot update another user's profile")
        if not isinstance(changes, dict) or not changes:
            raise ApiError(400, "Non-empty JSON object required")
        privileged = {"role", "account_status"} & set(changes)
        if privileged and actor["role"] != "Administrator":
            raise ApiError(403, "Only administrators can change role or account status")
        if set(changes) - {"full_name", "email", "department", "role", "account_status"}:
            raise ApiError(400, "Only full_name, email, department, role and account_status can be updated")
        clean = {key: self._text(changes, key) for key in changes}
        if "role" in clean and clean["role"] not in ROLES:
            raise ApiError(400, "Invalid role; expected one of: " + ", ".join(sorted(ROLES)))
        if "account_status" in clean and clean["account_status"] not in STATUSES:
            raise ApiError(400, "Invalid account status; expected one of: " + ", ".join(sorted(STATUSES)))
        if user_id == actor["id"] and (clean.get("role", row["role"]) != row["role"]
                                       or clean.get("account_status", row["account_status"]) != row["account_status"]):
            # Prevents an administrator from locking every administrator out of the system.
            raise ApiError(400, "Administrators cannot change their own role or account status")
        if "email" in clean:
            clean["email"] = clean["email"].lower()
            if not EMAIL.fullmatch(clean["email"]):
                raise ApiError(400, "Invalid email format")
        try:
            result = self.repo.update(user_id, clean)
        except sqlite3.IntegrityError:
            raise ApiError(409, "Email already exists") from None
        return self._public(result)

    def delete_user(self, user_id, actor):
        """Delete a user unless it is the current administrator's account.

        :param user_id: User primary key to delete.
        :type user_id: int
        :param actor: Authenticated requesting user.
        :type actor: sqlite3.Row
        :raises ApiError: If the user is missing, self-deletion is attempted,
            or related records prevent deletion.
        """
        if self.repo.get_by_id(user_id) is None:
            raise ApiError(404, "User not found")
        if user_id == actor["id"]:
            raise ApiError(400, "Administrator cannot delete own account")
        try:
            self.repo.delete(user_id)
        except sqlite3.IntegrityError:
            raise ApiError(409, "Cannot delete user referenced by other records") from None
