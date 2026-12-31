"""Secure token storage service with encrypted SQLite database.

This module provides secure storage for JWT tokens using SQLite with
field-level encryption via Fernet symmetric encryption.

The store is also the authority on whether an API token is still valid
(finding S1).  Every API token carries a ``jti`` that is recorded here, and
the JWT manager's blocklist callback calls :meth:`TokenStorageService.
is_api_token_active` on every request.  A token that was revoked, deleted,
has passed its stored expiry, or was never recorded is rejected, even when
its signature is valid.
"""

import base64
import hashlib
import logging
import os
import secrets
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import (
    Boolean,
    DateTime,
    Engine,
    String,
    Text,
    and_,
    create_engine,
    inspect,
    or_,
    text,
    update,
)
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from sbom_graph_api.config import DatabaseConfig, get_config
from sbom_graph_api.utils.token_scopes import effective_scopes, parse_scopes, serialise_scopes

logger = logging.getLogger(__name__)

# API tokens created before the jti check existed may have no expiry at all.
# The migration gives each of them this many days from the upgrade, so CI
# jobs keep working while their owners replace them, and then they stop.
LEGACY_NO_EXPIRY_GRACE_DAYS = 90

# SQLite busy timeout, set explicitly (S7 design §11 issue 10): a worker that
# finds the database locked waits this long, then fails closed.
SQLITE_BUSY_TIMEOUT_SECONDS = 5.0

# Login-session rows are kept this long after they end (expiry or
# revocation), for audit, then deleted by the sweep at login (S7).
LOGIN_SESSION_RETENTION = timedelta(days=30)

#: Reasons recorded in ``login_sessions.revoked_reason``.
SESSION_REVOKE_REASONS = frozenset(
    {
        "logout",
        "user_disabled",
        "user_deleted",
        "password_changed",
        "password_reset",
        "admin_revoked",
    }
)


def hash_sid(sid: str) -> str:
    """SHA-256 of a login-session id, hex.  The ``sid`` itself is never stored."""
    return hashlib.sha256(sid.encode("utf-8")).hexdigest()


def _naive(value: datetime) -> datetime:
    """``value`` as naive UTC (SQLite returns naive values; new rows may be aware)."""
    if value.tzinfo is None:
        return value
    return value.astimezone(UTC).replace(tzinfo=None)


def _utcnow() -> datetime:
    """Naive UTC now, as SQLite stores it."""
    return datetime.now(UTC).replace(tzinfo=None)


class Base(DeclarativeBase):  # pylint: disable=too-few-public-methods
    """SQLAlchemy declarative base for all models."""


class StoredToken(Base):  # pylint: disable=too-few-public-methods
    """SQLAlchemy model for stored tokens."""

    __tablename__ = "tokens"
    __table_args__ = (
        # Compound unique constraint: same user can't have duplicate token names
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(255), index=True)
    token_name: Mapped[str] = mapped_column(String(255))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)  # SHA-256 hash for lookup
    encrypted_token: Mapped[str] = mapped_column(Text)  # Fernet-encrypted token
    created_at: Mapped[datetime] = mapped_column(default=lambda: datetime.now(UTC))
    expires_at: Mapped[datetime | None] = mapped_column(default=None)
    last_used_at: Mapped[datetime | None] = mapped_column(default=None)
    is_revoked: Mapped[bool] = mapped_column(default=False)
    description: Mapped[str | None] = mapped_column(Text, default=None)
    # JWT ID of the token; the per-request validity lookup key.  Nullable
    # only for rows written before the column existed.
    jti: Mapped[str | None] = mapped_column(String(64), unique=True, index=True, default=None)
    # Space-separated scopes (threat model IA1); authoritative, read on every
    # request.  NULL marks a token created before scopes existed, which gets
    # token_scopes.LEGACY_SCOPES.
    scopes: Mapped[str | None] = mapped_column(Text, default=None)
    # SHA-256 of the login session's sid that minted this token (S7 design
    # §11 issue 4): revoking that session revokes the token too.  NULL for
    # tokens minted before the column existed or without a session.
    created_by_sid_hash: Mapped[str | None] = mapped_column(String(64), index=True, default=None)
    # The LDAP directory entry this credential belongs to (S7 round 4, M1):
    # its immutable identifier (``entryUUID:...``, ``objectGUID:<hex>`` or
    # ``dn:<DN>``) and its DN, read at login with the service bind.  A
    # credential is refused when the directory's entry for the username has
    # another identifier, so a re-created or reused username revives
    # nothing.  NULL for local users, LDAP without a service bind, and rows
    # written before the columns existed.  Personal data: kept as long as
    # the row (see the threat model's personal data schema).
    directory_id: Mapped[str | None] = mapped_column(String(512), default=None)
    directory_dn: Mapped[str | None] = mapped_column(Text, default=None)


class LoginSession(Base):  # pylint: disable=too-few-public-methods
    """One interactive login (threat model S7).

    Every browser credential (the Flask session cookie and the session JWTs)
    carries this row's ``sid``; revoking the row ends all of them.  Only the
    SHA-256 of the ``sid`` is stored, so a copy of the database cannot be
    replayed as a session.  No IP address or user agent is kept
    (minimisation).  Rows are deleted ``LOGIN_SESSION_RETENTION`` after they
    end.
    """

    __tablename__ = "login_sessions"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    sid_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    username: Mapped[str] = mapped_column(String(255), index=True)
    auth_method: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(default=_utcnow)
    expires_at: Mapped[datetime] = mapped_column(index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(default=None, index=True)
    revoked_reason: Mapped[str | None] = mapped_column(String(32), default=None)
    # The LDAP directory entry this credential belongs to (S7 round 4, M1):
    # its immutable identifier (``entryUUID:...``, ``objectGUID:<hex>`` or
    # ``dn:<DN>``) and its DN, read at login with the service bind.  A
    # credential is refused when the directory's entry for the username has
    # another identifier, so a re-created or reused username revives
    # nothing.  NULL for local users, LDAP without a service bind, and rows
    # written before the columns existed.  Personal data: kept as long as
    # the row (see the threat model's personal data schema).
    directory_id: Mapped[str | None] = mapped_column(String(512), default=None)
    directory_dn: Mapped[str | None] = mapped_column(Text, default=None)


class TokenStorageError(Exception):
    """Raised when token storage operations fail."""


class LoginSessionRefused(TokenStorageError):
    """A login session was not recorded because the account changed during sign-in."""


class TokenStorageService:
    """Service for securely storing and managing JWT tokens."""

    def __init__(self, config: DatabaseConfig | None = None):
        """Initialize token storage service.

        Args:
            config: Database configuration. If None, loads from environment.
        """
        self.config = config or get_config().database
        self._engine = None
        self._session_factory = None
        self._fernet: Fernet | None = None

    def _get_fernet(self) -> Fernet:
        """Get or create Fernet encryption instance."""
        if self._fernet is None:
            # Derive a valid Fernet key from the configured encryption key
            key = self.config.encryption_key.encode("utf-8")
            # Use SHA-256 to derive a 32-byte key, then base64 encode for Fernet
            derived_key = hashlib.sha256(key).digest()
            fernet_key = base64.urlsafe_b64encode(derived_key)
            self._fernet = Fernet(fernet_key)
        return self._fernet

    def _get_engine(self):
        """Get or create SQLAlchemy engine."""
        if self._engine is None:
            # Ensure directory exists
            db_dir = os.path.dirname(self.config.path)
            if db_dir and not os.path.exists(db_dir):
                os.makedirs(db_dir, mode=0o700)

            # Create SQLite engine
            # hide_parameters keeps bound values (token hashes, ciphertext,
            # usernames) out of SQLAlchemy's exception text, which callers log.
            self._engine = create_engine(
                f"sqlite:///{self.config.path}",
                echo=False,
                hide_parameters=True,
                connect_args={
                    "check_same_thread": False,
                    "timeout": SQLITE_BUSY_TIMEOUT_SECONDS,
                },
            )

            # Create tables if they don't exist (login_sessions included: an
            # older database gains it here, and nothing else is touched).
            Base.metadata.create_all(self._engine)
            self._migrate_schema(self._engine)

            self._session_factory = sessionmaker(bind=self._engine)
            try:
                self._backfill_legacy_tokens()
            except Exception as e:  # pylint: disable=broad-exception-caught
                # Legacy tokens without a jti stay rejected; new ones work.
                logger.error("Token backfill failed; legacy API tokens stay rejected")
                # nosemgrep: python-logger-credential-disclosure -- logs the decode error, not the token, not a secret
                logger.debug("Token backfill error: %s", e)

        return self._engine

    @staticmethod
    def _migrate_schema(engine: Engine) -> None:
        """Add the columns newer than the first release to an older database.

        ``tokens``: ``jti``, ``scopes``, ``created_by_sid_hash``,
        ``directory_id`` and ``directory_dn``; ``login_sessions``:
        ``directory_id`` and ``directory_dn``.

        ``create_all`` creates missing tables but never alters existing
        ones.  Several gunicorn workers can run this at once: a worker that
        loses the race gets "duplicate column" and carries on.  Rows that
        predate ``scopes`` keep NULL there and count as legacy tokens.
        """
        columns = {col["name"] for col in inspect(engine).get_columns("tokens")}
        # Fixed DDL strings only; nothing user-supplied reaches them.
        migrations = (
            ("jti", "ALTER TABLE tokens ADD COLUMN jti VARCHAR(64)"),
            ("scopes", "ALTER TABLE tokens ADD COLUMN scopes TEXT"),
            (
                "created_by_sid_hash",
                "ALTER TABLE tokens ADD COLUMN created_by_sid_hash VARCHAR(64)",
            ),
        )
        # S7 round 4 (M1): the directory identity, on both credential tables.
        # Additive and nullable; what a NULL means is decided per request
        # (routes/auth.py, _same_directory_entry).
        session_columns = {col["name"] for col in inspect(engine).get_columns("login_sessions")}
        migrations += (
            ("directory_id", "ALTER TABLE tokens ADD COLUMN directory_id VARCHAR(512)"),
            ("directory_dn", "ALTER TABLE tokens ADD COLUMN directory_dn TEXT"),
        )
        session_migrations = (
            ("directory_id", "ALTER TABLE login_sessions ADD COLUMN directory_id VARCHAR(512)"),
            ("directory_dn", "ALTER TABLE login_sessions ADD COLUMN directory_dn TEXT"),
        )
        for table, present, steps in (
            ("tokens", columns, migrations),
            ("login_sessions", session_columns, session_migrations),
        ):
            for column, ddl in steps:
                if column in present:
                    continue
                try:
                    with engine.begin() as conn:
                        conn.execute(text(ddl))
                    # nosemgrep: python-logger-credential-disclosure -- logs a table and column name from the fixed tuples above, not a secret
                    logger.info("Token database migrated: added %s.%s", table, column)
                except OperationalError as exc:
                    if "duplicate column" not in str(exc).lower():
                        raise
        with engine.begin() as conn:
            conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_tokens_jti ON tokens (jti)"))
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_tokens_created_by_sid_hash "
                    "ON tokens (created_by_sid_hash)"
                )
            )

    def _backfill_legacy_tokens(self) -> None:
        """Record the ``jti`` of tokens stored before the column existed.

        Each stored token is decrypted and its signature verified with the
        configured JWT key before its ``jti`` is trusted.  A row whose token
        cannot be decrypted or verified keeps ``jti`` NULL, so that token is
        rejected (fail closed).  Rows with no expiry get one,
        ``LEGACY_NO_EXPIRY_GRACE_DAYS`` from now.
        """
        try:
            jwt_config = get_config().jwt
        except Exception:  # pylint: disable=broad-exception-caught
            logger.warning("Token backfill skipped: JWT configuration unavailable")
            return
        now = datetime.now(UTC).replace(tzinfo=None)
        grace = now + timedelta(days=LEGACY_NO_EXPIRY_GRACE_DAYS)
        with self._get_session() as session:
            legacy = session.query(StoredToken).filter(StoredToken.jti.is_(None)).all()
            for row in legacy:
                raw = self._decrypt_token(row.encrypted_token)
                if raw is None:
                    continue
                try:
                    claims = jwt.decode(
                        raw,
                        jwt_config.secret_key,
                        algorithms=[jwt_config.algorithm],
                        options={"verify_exp": False, "verify_aud": False},
                    )
                except jwt.PyJWTError:
                    logger.warning("Token %d not verifiable; it stays rejected", row.id)
                    continue
                if claims.get("jti"):
                    row.jti = str(claims["jti"])
                if row.expires_at is None and not row.is_revoked:
                    row.expires_at = grace
                    # nosemgrep: python-logger-credential-disclosure -- logs a token row ID and date, not a secret
                    logger.warning(
                        "API token %d had no expiry; it now expires on %s",
                        row.id,
                        grace.date().isoformat(),
                    )
            if legacy:
                session.commit()
                logger.info("Token backfill examined %d legacy rows", len(legacy))

    def _get_session(self) -> Session:
        """Get a new database session."""
        self._get_engine()
        if self._session_factory is None:  # _get_engine() initialises it
            raise RuntimeError("Database session factory is not initialised")
        return self._session_factory()

    def _hash_token(self, token: str) -> str:
        """Create a SHA-256 hash of a token for lookup.

        Args:
            token: The JWT token to hash

        Returns:
            Hex-encoded SHA-256 hash
        """
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _encrypt_token(self, token: str) -> str:
        """Encrypt a token using Fernet.

        Args:
            token: The JWT token to encrypt

        Returns:
            Base64-encoded encrypted token
        """
        fernet = self._get_fernet()
        encrypted = fernet.encrypt(token.encode("utf-8"))
        return encrypted.decode("utf-8")

    def _decrypt_token(self, encrypted_token: str) -> str | None:
        """Decrypt an encrypted token.

        Args:
            encrypted_token: The encrypted token

        Returns:
            Decrypted token or None if decryption fails
        """
        try:
            fernet = self._get_fernet()
            decrypted = fernet.decrypt(encrypted_token.encode("utf-8"))
            return decrypted.decode("utf-8")
        except InvalidToken:
            logger.error("Failed to decrypt token - invalid encryption key or corrupted data")
            return None

    def store_token(
        self,
        username: str,
        token: str,
        token_name: str,
        expires_at: datetime | None = None,
        description: str | None = None,
        jti: str | None = None,
        scopes: Iterable[str] | None = None,
        created_by_sid: str | None = None,
        created_at: datetime | None = None,
        directory_id: str | None = None,
        directory_dn: str | None = None,
    ) -> int:
        """Store a JWT token securely.

        Args:
            username: The username associated with the token
            token: The JWT token to store
            token_name: A user-friendly name for the token
            expires_at: Optional expiration datetime
            description: Optional description
            jti: The token's JWT ID.  Required for an API token to be
                accepted by :meth:`is_api_token_active`.
            scopes: The token's scopes (threat model IA1).  None stores a
                legacy token, which gets ``LEGACY_SCOPES``; new API tokens
                always pass their scopes.
            created_by_sid: The login session that minted the token (S7).
                Only its hash is stored; revoking that session revokes the
                token.  The row is written only if that session is still
                open, in the same transaction, so a token minted while a
                logout or revocation commits cannot outlive it (S7
                implementation review, issue 6).
            created_at: When the minting request began (naive UTC); default
                now.  Compared with the owner's ``tokens_valid_after``, so a
                reset that commits while the token is being minted ends it.
            directory_id: The LDAP entry identifier of the minting login
                session (S7 round 4, M1); None for local users.
            directory_dn: That entry's DN, read on each request (L2).

        Returns:
            The ID of the stored token

        Raises:
            TokenStorageError: If storage fails or token name already exists for user
        """
        try:
            with self._get_session() as session:
                # Check if token name already exists for this user (active tokens only)
                existing = (
                    session.query(StoredToken)
                    .filter(
                        StoredToken.username == username,
                        StoredToken.token_name == token_name,
                        StoredToken.is_revoked.is_(False),
                    )
                    .first()
                )
                if existing:
                    raise TokenStorageError(
                        f"A token named '{token_name}' already exists. Please choose a different name."
                    )

                stored_token = StoredToken(
                    username=username,
                    token_name=token_name,
                    token_hash=self._hash_token(token),
                    encrypted_token=self._encrypt_token(token),
                    expires_at=expires_at,
                    description=description,
                    jti=jti,
                    scopes=None if scopes is None else serialise_scopes(scopes),
                    created_by_sid_hash=hash_sid(created_by_sid) if created_by_sid else None,
                    directory_id=directory_id,
                    directory_dn=directory_dn,
                )
                if created_at is not None:
                    stored_token.created_at = created_at

                session.add(stored_token)
                # Insert first, then check the session: the insert takes the
                # write lock, so no revocation can commit between the check
                # and this commit.
                session.flush()
                if created_by_sid and not self._login_session_is_open(
                    session, hash_sid(created_by_sid)
                ):
                    session.rollback()
                    raise TokenStorageError("The session creating this token has ended")
                session.commit()
                token_id: int = stored_token.id

                # nosemgrep: python-logger-credential-disclosure -- logs the token's name and owner, not a secret
                logger.info("Stored token '%s' for user %s", token_name, username)
                return token_id

        except Exception as e:  # pylint: disable=broad-exception-caught
            # nosemgrep: python-logger-credential-disclosure -- logs the database error (bound values hidden), not a secret
            logger.error("Failed to store token: %s", e)
            raise TokenStorageError(f"Failed to store token: {e}") from e

    @staticmethod
    def _local_user_still_signs_in(
        session: Session, username: str, password_hash: str, created_at: datetime
    ) -> bool:
        """Whether the local user row still admits a session that began at ``created_at``.

        Read with fixed SQL (bound parameters, AGENTS.md rule 9) because the
        ``local_users`` model belongs to the user store, which imports this
        module; both live in this file.
        """
        query = text(
            "SELECT password_hash, is_active, sessions_valid_after "
            "FROM local_users WHERE username = :username"
        ).columns(password_hash=String(), is_active=Boolean(), sessions_valid_after=DateTime())
        row = session.execute(query, {"username": username}).first()
        if row is None or not row.is_active or row.password_hash != password_hash:
            return False
        return row.sessions_valid_after is None or created_at >= row.sessions_valid_after

    @staticmethod
    def _login_session_is_open(session: Session, sid_hash: str) -> bool:
        """Whether the login session ``sid_hash`` is unrevoked and unexpired."""
        row = (
            session.query(LoginSession.id)
            .filter(
                LoginSession.sid_hash == sid_hash,
                LoginSession.revoked_at.is_(None),
                LoginSession.expires_at > _utcnow(),
            )
            .first()
        )
        return row is not None

    def get_token(self, token_id: int, username: str) -> dict[str, Any] | None:
        """Retrieve a stored token by ID.

        Args:
            token_id: The token ID
            username: The username (for authorization check)

        Returns:
            Token details dict or None if not found
        """
        try:
            with self._get_session() as session:
                stored = (
                    session.query(StoredToken)
                    .filter(
                        StoredToken.id == token_id,
                        StoredToken.username == username,
                        StoredToken.is_revoked.is_(False),
                    )
                    .first()
                )

                if not stored:
                    return None

                # Update last used timestamp
                stored.last_used_at = datetime.now(UTC)
                session.commit()

                created = stored.created_at
                expires = stored.expires_at
                last_used = stored.last_used_at

                result = {
                    "id": stored.id,
                    "username": stored.username,
                    "token_name": stored.token_name,
                    "token": self._decrypt_token(
                        str(stored.encrypted_token),
                    ),
                    "created_at": (created.isoformat() if created is not None else None),
                    "expires_at": (expires.isoformat() if expires is not None else None),
                    "last_used_at": (last_used.isoformat() if last_used is not None else None),
                    "description": stored.description,
                    "scopes": sorted(effective_scopes(parse_scopes(stored.scopes))),
                    "legacy_scopes": stored.scopes is None,
                }

                return result

        except Exception as e:  # pylint: disable=broad-exception-caught
            # nosemgrep: python-logger-credential-disclosure -- logs the database error (bound values hidden), not a secret
            logger.error("Failed to retrieve token: %s", e)
            return None

    def list_tokens(self, username: str, include_revoked: bool = False) -> list[dict[str, Any]]:
        """List all tokens for a user (without the actual token values).

        Args:
            username: The username
            include_revoked: If True, include revoked tokens in the list

        Returns:
            List of token metadata dicts
        """
        try:
            with self._get_session() as session:
                # Do not log other users' usernames or load every row here: this
                # runs on each token listing (threat model P2).
                query = session.query(StoredToken).filter(StoredToken.username == username)

                if not include_revoked:
                    query = query.filter(StoredToken.is_revoked.is_(False))

                tokens = query.order_by(StoredToken.created_at.desc()).all()

                # nosemgrep: python-logger-credential-disclosure -- logs a count and a username, not a secret
                logger.debug("Found %d tokens for user '%s'", len(tokens), username)

                # Get current time for expiration check (use naive datetime for SQLite compatibility)
                now = datetime.now(UTC).replace(tzinfo=None)

                result = []
                for t in tokens:
                    t_created = t.created_at
                    t_expires = t.expires_at
                    t_last_used = t.last_used_at
                    result.append(
                        {
                            "id": t.id,
                            "token_name": t.token_name,
                            "created_at": (
                                t_created.isoformat() if t_created is not None else None
                            ),
                            "expires_at": (
                                t_expires.isoformat() if t_expires is not None else None
                            ),
                            "last_used_at": (
                                t_last_used.isoformat() if t_last_used is not None else None
                            ),
                            "description": t.description,
                            "is_expired": (t_expires is not None and t_expires < now),
                            "is_revoked": bool(t.is_revoked),
                            "scopes": sorted(effective_scopes(parse_scopes(t.scopes))),
                            "legacy_scopes": t.scopes is None,
                        }
                    )

                return result

        except Exception as e:  # pylint: disable=broad-exception-caught
            # nosemgrep: python-logger-credential-disclosure -- logs a username and the database error, not a secret
            logger.error("Failed to list tokens for user '%s': %s", username, e)
            return []

    def revoke_token(self, token_id: int, username: str) -> bool:
        """Revoke a stored token.

        Args:
            token_id: The token ID to revoke
            username: The username (for authorization check)

        Returns:
            True if revoked, False if not found
        """
        try:
            with self._get_session() as session:
                stored = (
                    session.query(StoredToken)
                    .filter(
                        StoredToken.id == token_id,
                        StoredToken.username == username,
                    )
                    .first()
                )

                if not stored:
                    return False

                stored.is_revoked = True
                session.commit()

                # nosemgrep: python-logger-credential-disclosure -- logs a token row ID and owner, not a secret
                logger.info("Revoked token %d for user %s", token_id, username)
                return True

        except Exception as e:  # pylint: disable=broad-exception-caught
            # nosemgrep: python-logger-credential-disclosure -- logs the database error (bound values hidden), not a secret
            logger.error("Failed to revoke token: %s", e)
            return False

    def delete_token(self, token_id: int, username: str) -> bool:
        """Permanently delete a stored token.

        Args:
            token_id: The token ID to delete
            username: The username (for authorization check)

        Returns:
            True if deleted, False if not found
        """
        try:
            with self._get_session() as session:
                stored = (
                    session.query(StoredToken)
                    .filter(
                        StoredToken.id == token_id,
                        StoredToken.username == username,
                    )
                    .first()
                )

                if not stored:
                    return False

                session.delete(stored)
                session.commit()

                # nosemgrep: python-logger-credential-disclosure -- logs a token row ID and owner, not a secret
                logger.info("Deleted token %d for user %s", token_id, username)
                return True

        except Exception as e:  # pylint: disable=broad-exception-caught
            # nosemgrep: python-logger-credential-disclosure -- logs the database error (bound values hidden), not a secret
            logger.error("Failed to delete token: %s", e)
            return False

    def is_token_valid(self, token: str) -> bool:
        """Check if a token is valid (not revoked and not expired).

        Args:
            token: The JWT token to check

        Returns:
            True if valid, False otherwise
        """
        try:
            with self._get_session() as session:
                token_hash = self._hash_token(token)

                stored = (
                    session.query(StoredToken).filter(StoredToken.token_hash == token_hash).first()
                )

                if not stored:
                    return True

                if bool(stored.is_revoked):
                    return False

                now = datetime.now(UTC).replace(tzinfo=None)
                expires = stored.expires_at
                if expires is not None and expires < now:
                    return False

                return True

        except Exception as e:  # pylint: disable=broad-exception-caught
            # nosemgrep: python-logger-credential-disclosure -- logs the database error (bound values hidden), not a secret
            logger.error("Failed to validate token: %s", e)
            return False

    def is_api_token_active(self, jti: str | None, username: str | None) -> bool:
        """Whether an API token may still be used.  Called on every request.

        One indexed lookup by ``jti``.  The token is active only if a row
        exists for it, belongs to ``username``, is not revoked and has not
        passed its stored expiry.  Any error answers False (fail closed).

        Args:
            jti: The ``jti`` claim of the presented token.
            username: The ``sub`` claim of the presented token.

        Returns:
            True if the token may be used, False otherwise.
        """
        return self.get_active_api_token_scopes(jti, username) is not None

    def get_active_api_token_scopes(
        self, jti: str | None, username: str | None, not_before: datetime | None = None
    ) -> frozenset[str] | None:
        """The scopes of an active API token, or None if it may not be used.

        Same single indexed lookup and the same rules as
        :meth:`is_api_token_active`, so the revocation check and the scope
        check (threat model IA1) read one row.  A legacy row (``scopes``
        NULL) answers ``LEGACY_SCOPES``.  Any error answers None (fail
        closed).

        Args:
            jti: The ``jti`` claim of the presented token.
            username: The ``sub`` claim of the presented token.
            not_before: The owner's ``tokens_valid_after`` (naive UTC): a
                token created before it is rejected (S7 implementation
                review, issue 2).  None: no limit.

        Returns:
            The token's stored scopes, or None to reject the token.
        """
        if not jti or not username:
            return None
        try:
            with self._get_session() as session:
                stored = session.query(StoredToken).filter(StoredToken.jti == jti).first()
                if stored is None or stored.username != username or stored.is_revoked:
                    return None
                expires = stored.expires_at
                now = datetime.now(UTC).replace(tzinfo=None)
                if expires is not None and expires <= now:
                    return None
                if not_before is not None and _naive(stored.created_at) < not_before:
                    return None
                return effective_scopes(parse_scopes(stored.scopes))
        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error("API token check failed; rejecting the token")
            # nosemgrep: python-logger-credential-disclosure -- logs the database error (bound values hidden), not a secret
            logger.debug("API token check error: %s", e)
            return None

    def get_api_token_directory_identity(self, jti: str) -> tuple[str | None, str | None]:
        """The ``(directory_id, directory_dn)`` recorded on API token ``jti`` (S7 round 4).

        Errors propagate: the caller fails closed and logs.
        """
        with self._get_session() as session:
            row = (
                session.query(StoredToken.directory_id, StoredToken.directory_dn)
                .filter(StoredToken.jti == jti)
                .first()
            )
            return (None, None) if row is None else (row[0], row[1])

    def revoke_user_api_tokens(self, username: str) -> int:
        """Revoke every API token of ``username`` (admin password reset, S7).

        Returns:
            The number of tokens revoked.

        Raises:
            TokenStorageError: If the write fails.
        """
        try:
            with self._get_session() as session:
                result = session.execute(
                    update(StoredToken)
                    .where(StoredToken.username == username, StoredToken.is_revoked.is_(False))
                    .values(is_revoked=True)
                )
                session.commit()
                return int(getattr(result, "rowcount", 0) or 0)
        except Exception as e:
            logger.exception("Failed to revoke a user's API tokens")
            raise TokenStorageError("Failed to revoke API tokens") from e

    # ------------------------------------------------------------------
    # Login sessions (threat model S7)
    # ------------------------------------------------------------------

    def create_login_session(
        self,
        username: str,
        auth_method: str,
        lifetime: timedelta,
        created_at: datetime | None = None,
        expect_password_hash: str | None = None,
        directory_id: str | None = None,
        directory_dn: str | None = None,
    ) -> str:
        """Record a new interactive login and return its ``sid``.

        The ``sid`` is 32 random bytes (``secrets.token_urlsafe(32)``); only
        its SHA-256 is stored.  Also sweeps rows that ended more than
        ``LOGIN_SESSION_RETENTION`` ago, so the table stays bounded without a
        scheduler.

        Args:
            username: The signed-in identity.
            auth_method: ``local`` or ``ldap``.
            lifetime: Absolute lifetime; refresh never extends it.
            created_at: When the login began (naive UTC), before its password
                check; default now.  A password change or reset committed
                after this time ends the session even though it is recorded
                later (S7 implementation review, issue 1).
            expect_password_hash: For a local user, the password hash that
                was verified (or just set) for this sign-in.  Once the
                insert holds the write lock, the user row is read in the same
                transaction; the session is refused unless the user exists,
                is enabled, still has this hash and ``created_at`` is not
                before ``sessions_valid_after``.  So a change committed at
                any moment before this commit ends the sign-in, and one
                committed after it stamps a later ``sessions_valid_after``
                (third review N3).
            directory_id: For LDAP with a service bind, the identifier of
                the directory entry that signed in (S7 round 4, M1).
            directory_dn: That entry's DN, read on each request (L2).

        Returns:
            The new ``sid``.  Never log it.

        Raises:
            TokenStorageError: If the row cannot be written (the login must
                then fail: a credential without a row would be rejected).
        """
        sid = secrets.token_urlsafe(32)
        now = created_at if created_at is not None else _utcnow()
        try:
            with self._get_session() as session:
                session.add(
                    LoginSession(
                        sid_hash=hash_sid(sid),
                        username=username,
                        auth_method=auth_method,
                        created_at=now,
                        expires_at=now + lifetime,
                        directory_id=directory_id,
                        directory_dn=directory_dn,
                    )
                )
                if expect_password_hash is not None:
                    session.flush()  # takes the write lock
                    if not self._local_user_still_signs_in(
                        session, username, expect_password_hash, now
                    ):
                        session.rollback()
                        raise LoginSessionRefused("The account changed during sign-in")
                session.commit()
        except LoginSessionRefused:
            logger.info("Sign-in refused: the account changed while it was being checked")
            raise
        except Exception as e:
            logger.exception("Failed to record a login session")
            raise TokenStorageError("Failed to record login session") from e
        try:
            self.sweep_login_sessions()
        except Exception:  # pylint: disable=broad-exception-caught
            # The sweep is housekeeping; the login still counts.
            logger.exception("Login-session sweep failed")
        return sid

    def get_login_session(self, sid: str | None) -> dict[str, Any] | None:
        """The stored row for ``sid``, or None when there is none.

        One lookup on the unique ``sid_hash`` index.  Errors propagate: the
        caller fails closed and logs (S7 design §6).

        Returns:
            ``username``, ``auth_method``, ``created_at``, ``expires_at``,
            ``revoked_at`` and ``revoked_reason`` (naive UTC datetimes), and
            ``directory_id`` and ``directory_dn`` (S7 round 4).
        """
        if not sid:
            return None
        with self._get_session() as session:
            row = session.query(LoginSession).filter(LoginSession.sid_hash == hash_sid(sid)).first()
            if row is None:
                return None
            return {
                "username": row.username,
                "auth_method": row.auth_method,
                "created_at": row.created_at,
                "expires_at": row.expires_at,
                "revoked_at": row.revoked_at,
                "revoked_reason": row.revoked_reason,
                "directory_id": row.directory_id,
                "directory_dn": row.directory_dn,
            }

    def revoke_login_sessions(self, sids: Iterable[str], reason: str) -> int:
        """Revoke the sessions named by ``sids`` and the API tokens they minted.

        Already-revoked rows keep their first reason.  One transaction, so a
        session is never revoked while its tokens survive.

        Args:
            sids: Session ids taken from presented credentials.
            reason: One of :data:`SESSION_REVOKE_REASONS`.

        Returns:
            The number of sessions newly revoked.

        Raises:
            ValueError: If ``reason`` is unknown.
            TokenStorageError: If the write fails.
        """
        hashes = sorted({hash_sid(s) for s in sids if s})
        return self._revoke_sessions(LoginSession.sid_hash.in_(hashes), hashes, reason)

    def revoke_user_sessions(self, username: str, reason: str) -> int:
        """Revoke every live session of ``username`` and the tokens they minted.

        A session that already expired is left alone: it was not signed out
        by this action, so the tokens it minted are not "tokens of a session
        this change signs out" and a password change that keeps API tokens
        keeps them (S7 implementation review, issue 8).  Its own credentials
        are refused by expiry already.

        Args:
            username: The user whose sessions end.
            reason: One of :data:`SESSION_REVOKE_REASONS`.

        Returns:
            The number of sessions newly revoked.

        Raises:
            ValueError: If ``reason`` is unknown.
            TokenStorageError: If the write fails.
        """
        live = and_(LoginSession.username == username, LoginSession.expires_at > _utcnow())
        return self._revoke_sessions(live, None, reason)

    def revoke_all_sessions(self, reason: str = "admin_revoked") -> int:
        """Sign everyone out: one ``UPDATE`` over every open session (S7 §6).

        Returns:
            The number of sessions newly revoked.

        Raises:
            ValueError: If ``reason`` is unknown.
            TokenStorageError: If the write fails.
        """
        return self._revoke_sessions(LoginSession.id.isnot(None), None, reason)

    def _revoke_sessions(self, condition: Any, hashes: list[str] | None, reason: str) -> int:
        """Revoke the open sessions matching ``condition`` and their API tokens."""
        if reason not in SESSION_REVOKE_REASONS:
            raise ValueError("unknown session revocation reason")
        if hashes is not None and not hashes:
            return 0
        now = _utcnow()
        try:
            with self._get_session() as session:
                open_rows = session.query(LoginSession.sid_hash).filter(
                    condition, LoginSession.revoked_at.is_(None)
                )
                ended = [h for (h,) in open_rows.all()]
                if not ended:
                    return 0
                session.execute(
                    update(LoginSession)
                    .where(LoginSession.sid_hash.in_(ended))
                    .values(revoked_at=now, revoked_reason=reason)
                )
                session.execute(
                    update(StoredToken)
                    .where(
                        StoredToken.created_by_sid_hash.in_(ended),
                        StoredToken.is_revoked.is_(False),
                    )
                    .values(is_revoked=True)
                )
                session.commit()
                return len(ended)
        except Exception as e:
            logger.exception("Failed to revoke login sessions")
            raise TokenStorageError("Failed to revoke login sessions") from e

    def sweep_login_sessions(self) -> int:
        """Delete session rows that ended more than ``LOGIN_SESSION_RETENTION`` ago.

        Returns:
            The number of rows deleted.
        """
        cutoff = _utcnow() - LOGIN_SESSION_RETENTION
        with self._get_session() as session:
            deleted = (
                session.query(LoginSession)
                .filter(or_(LoginSession.expires_at < cutoff, LoginSession.revoked_at < cutoff))
                .delete(synchronize_session=False)
            )
            session.commit()
            return int(deleted)

    def cleanup_expired(self) -> int:
        """Remove expired and revoked tokens from storage.

        Returns:
            Number of tokens removed
        """
        try:
            with self._get_session() as session:
                # Use naive datetime for SQLite compatibility
                now = datetime.now(UTC).replace(tzinfo=None)

                # Delete expired or revoked tokens
                deleted = (
                    session.query(StoredToken)
                    .filter(
                        StoredToken.is_revoked.is_(True)
                        | ((StoredToken.expires_at.isnot(None)) & (StoredToken.expires_at < now))
                    )
                    .delete(synchronize_session=False)
                )

                session.commit()

                if deleted > 0:
                    logger.info("Cleaned up %d expired/revoked tokens", deleted)

                return deleted

        except Exception as e:  # pylint: disable=broad-exception-caught
            # nosemgrep: python-logger-credential-disclosure -- logs the database error (bound values hidden), not a secret
            logger.error("Failed to cleanup tokens: %s", e)
            return 0


# Singleton instance
_token_storage: TokenStorageService | None = None


def get_token_storage() -> TokenStorageService:
    """Get the token storage service singleton."""
    global _token_storage  # pylint: disable=global-statement
    if _token_storage is None:
        _token_storage = TokenStorageService()
    return _token_storage


def reset_token_storage() -> None:
    """Reset the token storage singleton (useful for testing)."""
    global _token_storage  # pylint: disable=global-statement
    _token_storage = None
