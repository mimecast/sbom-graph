"""Local user storage service with password hashing.

This module provides local user authentication storage using SQLite with
secure password hashing via bcrypt/argon2.
"""

import hashlib
import logging
import os
import secrets
from datetime import UTC, datetime

from sqlalchemy import Engine, String, create_engine, inspect, select, text, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from sbom_graph_api.config import DatabaseConfig, get_config

# The token store's tables live in this same SQLite file (TOKEN_DB_PATH;
# app.create_app refuses to start otherwise), so a change to a user and the
# revocation of their sessions and tokens are one transaction.
from sbom_graph_api.services.token_storage import LoginSession, StoredToken

logger = logging.getLogger(__name__)

# Same explicit SQLite busy timeout as the token store (S7 design §11 issue 10).
SQLITE_BUSY_TIMEOUT_SECONDS = 5.0


def _utcnow() -> datetime:
    """Naive UTC now, as SQLite stores it."""
    return datetime.now(UTC).replace(tzinfo=None)


def _lock_for_write(session: Session) -> None:
    """Take SQLite's write lock now, before the caller reads the clock (S7, third review N3).

    A change stamps ``sessions_valid_after`` / ``tokens_valid_after`` with a
    time taken *after* this, so no session or token row (they live in this
    same file) can be written between the stamp and the commit: their
    inserts wait for this transaction, then see the change.  Waits up to
    the busy timeout for another writer.
    """
    session.execute(text("BEGIN IMMEDIATE"))


def _end_login_session_rows(session: Session, username: str, reason: str, now: datetime) -> int:
    """Revoke ``username``'s live login sessions and the API tokens they minted, in this transaction.

    The same rows :meth:`TokenStorageService.revoke_user_sessions` revokes,
    written in the password change, reset, disable or delete itself, so
    "tokens of a session this change signs out" end with the change even
    when "keep my API tokens" is ticked (third review N2).  Sessions that
    already expired are left alone.

    Returns:
        The number of sessions revoked.
    """
    tables = inspect(session.connection())
    if not tables.has_table(LoginSession.__tablename__):
        return 0
    live = (
        LoginSession.username == username,
        LoginSession.revoked_at.is_(None),
        LoginSession.expires_at > now,
    )
    if tables.has_table(StoredToken.__tablename__):
        minted_by_live = select(LoginSession.sid_hash).where(*live)
        session.execute(
            update(StoredToken)
            .where(
                StoredToken.created_by_sid_hash.in_(minted_by_live),
                StoredToken.is_revoked.is_(False),
            )
            .values(is_revoked=True)
        )
    result = session.execute(
        update(LoginSession).where(*live).values(revoked_at=now, revoked_reason=reason)
    )
    return int(getattr(result, "rowcount", 0) or 0)


def _revoke_api_token_rows(session: Session, username: str) -> int:
    """Mark every API token of ``username`` revoked, in the caller's transaction.

    The token store keeps its ``tokens`` table in this same SQLite file
    (``TOKEN_DB_PATH``), so the password change, reset, disable or delete and
    the token revocation commit or fail together (S7 implementation review,
    issue 3).  ``tokens_valid_after`` is what refuses the tokens; this keeps
    the token list truthful.  A database without the table (the token store
    never opened) has no tokens to revoke.

    Returns:
        The number of token rows marked revoked.
    """
    if not inspect(session.connection()).has_table(StoredToken.__tablename__):
        return 0
    result = session.execute(
        update(StoredToken)
        .where(StoredToken.username == username, StoredToken.is_revoked.is_(False))
        .values(is_revoked=True)
    )
    return int(getattr(result, "rowcount", 0) or 0)


class Base(DeclarativeBase):  # pylint: disable=too-few-public-methods
    """SQLAlchemy declarative base for all models."""


class LocalUser(Base):  # pylint: disable=too-few-public-methods
    """SQLAlchemy model for local users."""

    __tablename__ = "local_users"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    email: Mapped[str | None] = mapped_column(String(255), default=None)
    display_name: Mapped[str | None] = mapped_column(String(255), default=None)
    is_admin: Mapped[bool] = mapped_column(default=False)
    # May write VEX statements (threat model T7).  Admins may too.
    is_vex_author: Mapped[bool] = mapped_column(default=False)
    is_active: Mapped[bool] = mapped_column(default=True)
    must_change_password: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(default=lambda: datetime.now(UTC))
    updated_at: Mapped[datetime | None] = mapped_column(
        default=None, onupdate=lambda: datetime.now(UTC)
    )
    last_login_at: Mapped[datetime | None] = mapped_column(default=None)
    created_by: Mapped[str | None] = mapped_column(  # Username of admin who created
        String(255), default=None
    )
    # A login session counts only if it started at or after this (naive UTC)
    # time (threat model S7, design §11 issue 7).  Set in the same transaction
    # as a password change or reset and a disable, so no second write can fail
    # and leave old sessions alive.  Set at creation, so sessions of an
    # earlier, deleted user of the same name never count.  NULL: no limit.
    sessions_valid_after: Mapped[datetime | None] = mapped_column(default=None)
    # An API token counts only if it was created at or after this (naive UTC)
    # time (S7 implementation review, issue 2).  Set in the same write as a
    # password reset, a disable, a self-service change that does not keep the
    # tokens, and creation, so tokens with no live session link (legacy ones,
    # or ones whose session row was swept) end too, and a recreated user of
    # the same name inherits none.  NULL: no limit (users from before S7).
    tokens_valid_after: Mapped[datetime | None] = mapped_column(default=None)


class UserStorageError(Exception):
    """Raised when user storage operations fail."""


class UserStorageService:
    """Service for managing local users with password authentication."""

    # Password hashing parameters
    HASH_ITERATIONS = 600000  # PBKDF2 iterations (OWASP recommendation)
    SALT_LENGTH = 32

    def __init__(self, config: DatabaseConfig | None = None):
        """Initialize user storage service.

        Args:
            config: Database configuration. If None, loads from environment.
        """
        self.config = config or get_config().database
        self._engine = None
        self._session_factory = None

    def _get_engine(self):
        """Get or create SQLAlchemy engine."""
        if self._engine is None:
            # Ensure directory exists
            db_dir = os.path.dirname(self.config.path)
            if db_dir and not os.path.exists(db_dir):
                os.makedirs(db_dir, mode=0o700)

            # Create SQLite engine (reuse the same DB as tokens)
            # hide_parameters keeps bound values (password hashes, emails)
            # out of SQLAlchemy's exception text, which callers log.
            self._engine = create_engine(
                f"sqlite:///{self.config.path}",
                echo=False,
                hide_parameters=True,
                connect_args={
                    "check_same_thread": False,
                    "timeout": SQLITE_BUSY_TIMEOUT_SECONDS,
                },
            )

            # Create tables if they don't exist
            Base.metadata.create_all(self._engine)
            self._migrate_schema(self._engine)

            self._session_factory = sessionmaker(bind=self._engine)

        return self._engine

    @staticmethod
    def _migrate_schema(engine: Engine) -> None:
        """Add ``is_vex_author``, ``sessions_valid_after`` and ``tokens_valid_after``.

        ``create_all`` never alters an existing table.  Existing users get
        ``is_vex_author`` False (fail closed: nobody becomes a VEX author by
        upgrading), ``sessions_valid_after`` NULL (sessions from before the
        upgrade carry no ``sid`` and are rejected anyway, S7) and
        ``tokens_valid_after`` NULL (their API tokens keep working).  A gunicorn
        worker that loses the race gets "duplicate column" and carries on.
        """
        columns = {col["name"] for col in inspect(engine).get_columns("local_users")}
        # Fixed DDL strings only; nothing user-supplied reaches them.
        migrations = (
            (
                "is_vex_author",
                "ALTER TABLE local_users ADD COLUMN is_vex_author BOOLEAN NOT NULL DEFAULT 0",
            ),
            (
                "sessions_valid_after",
                "ALTER TABLE local_users ADD COLUMN sessions_valid_after DATETIME",
            ),
            (
                "tokens_valid_after",
                "ALTER TABLE local_users ADD COLUMN tokens_valid_after DATETIME",
            ),
        )
        for column, ddl in migrations:
            if column in columns:
                continue
            try:
                with engine.begin() as conn:
                    conn.execute(text(ddl))
                logger.info("User database migrated: added local_users.%s", column)
            except OperationalError as exc:
                if "duplicate column" not in str(exc).lower():
                    raise

    def _get_session(self) -> Session:
        """Get a new database session."""
        self._get_engine()
        if self._session_factory is None:  # _get_engine() initialises it
            raise RuntimeError("Database session factory is not initialised")
        return self._session_factory()

    def _hash_password(self, password: str, salt: bytes | None = None) -> tuple[str, bytes]:
        """Hash a password using PBKDF2-SHA256.

        Args:
            password: The plain text password
            salt: Optional salt (generated if not provided)

        Returns:
            Tuple of (hash_hex, salt)
        """
        if salt is None:
            salt = os.urandom(self.SALT_LENGTH)

        # Use PBKDF2 with SHA-256
        password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            self.HASH_ITERATIONS,
        )

        # Store as salt:hash in hex format
        combined = salt.hex() + ":" + password_hash.hex()
        return combined, salt

    def _verify_password(self, password: str, stored_hash: str) -> bool:
        """Verify a password against a stored hash.

        Args:
            password: The plain text password to verify
            stored_hash: The stored hash string (salt:hash format)

        Returns:
            True if password matches, False otherwise
        """
        try:
            salt_hex, _ = stored_hash.split(":")
            salt = bytes.fromhex(salt_hex)

            # Compute hash with same salt
            computed_hash, _ = self._hash_password(password, salt)

            # Constant-time comparison
            return secrets.compare_digest(computed_hash, stored_hash)
        except (ValueError, AttributeError):
            return False

    def _generate_temp_password(self, length: int = 16) -> str:
        """Generate a secure temporary password.

        Args:
            length: Password length

        Returns:
            Random password string
        """
        # Use a mix of characters that are easy to read/type
        alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"
        return "".join(secrets.choice(alphabet) for _ in range(length))

    def has_any_users(self) -> bool:
        """Check if any users exist in the database.

        Returns:
            True if at least one user exists
        """
        try:
            with self._get_session() as session:
                count = session.query(LocalUser).count()
                return count > 0
        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error("Failed to check user count: %s", e)
            return False

    def create_user(
        self,
        username: str,
        password: str | None = None,
        email: str | None = None,
        display_name: str | None = None,
        is_admin: bool = False,
        must_change_password: bool = True,
        created_by: str | None = None,
        is_vex_author: bool = False,
    ) -> tuple[LocalUser | None, str | None]:
        """Create a new local user.

        Args:
            username: Unique username
            password: Password (if None, generates temporary password)
            email: Optional email address
            display_name: Optional display name
            is_admin: Whether user is an admin
            must_change_password: Whether user must change password on login
            created_by: Username of admin who created this user
            is_vex_author: Whether the user may write VEX (threat model T7)

        Returns:
            Tuple of (LocalUser object, temp_password if generated else None)
        """
        try:
            with self._get_session() as session:
                # Check if username already exists
                existing = (
                    session.query(LocalUser).filter(LocalUser.username == username).first()  # pyright: ignore[reportGeneralTypeIssues]
                )
                if existing:
                    raise UserStorageError(f"Username '{username}' already exists")

                # Generate temp password if not provided
                temp_password = None
                if password is None:
                    temp_password = self._generate_temp_password()
                    password = temp_password

                password_hash, _ = self._hash_password(password)

                now = _utcnow()
                user = LocalUser(
                    username=username,
                    password_hash=password_hash,
                    email=email,
                    display_name=display_name or username,
                    is_admin=is_admin,
                    is_vex_author=is_vex_author,
                    must_change_password=must_change_password,
                    created_by=created_by,
                    sessions_valid_after=now,
                    tokens_valid_after=now,
                )

                session.add(user)
                session.commit()

                # Refresh to get the ID
                session.refresh(user)
                user_id = user.id  # pyright: ignore[reportReturnType]

                logger.info("Created user '%s' (admin=%s)", username, is_admin)

                # Return a detached copy
                return self.get_user_by_id(user_id), temp_password

        except UserStorageError:
            raise
        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error("Failed to create user: %s", e)
            raise UserStorageError(f"Failed to create user: {e}") from e

    def create_first_user(self, username: str, password: str) -> LocalUser | None:
        """Create the first user as admin (bootstrap).

        This should only be called when no users exist. The first user
        is automatically made an admin and doesn't need to change password.

        Args:
            username: Username for the first user
            password: Password for the first user

        Returns:
            The created LocalUser or None if users already exist
        """
        if self.has_any_users():
            logger.warning("Attempted to create first user when users already exist")
            return None

        try:
            user, _ = self.create_user(
                username=username,
                password=password,
                is_admin=True,
                must_change_password=False,
                created_by="system",
            )
            logger.info("Created first admin user: %s", username)
            return user
        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error("Failed to create first user: %s", e)
            return None

    def authenticate(self, username: str, password: str) -> LocalUser | None:
        """Authenticate a user with username and password.

        Args:
            username: The username
            password: The password

        Returns:
            LocalUser if authentication succeeds, None otherwise
        """
        try:
            with self._get_session() as session:
                user = (
                    session.query(LocalUser)
                    .filter(
                        LocalUser.username == username,
                        LocalUser.is_active.is_(True),
                    )
                    .first()
                )

                if not user:
                    return None

                # Read before the commit below, which expires the row and
                # would reload whatever hash is stored by then.
                verified_hash = user.password_hash
                if not self._verify_password(  # pyright: ignore[reportArgumentType]
                    password, verified_hash
                ):
                    return None

                # Update last login time
                user.last_login_at = datetime.now(UTC)  # pyright: ignore[reportAttributeAccessIssue]
                session.commit()

                # Get user ID before closing session
                user_id = user.id  # pyright: ignore[reportReturnType]

                # Return fresh copy, carrying the hash that was verified: the
                # login session insert checks it is still the stored one
                # (S7, third review N3).
                fresh = self.get_user_by_id(user_id)
                if fresh is not None:
                    fresh.password_hash = verified_hash
                return fresh

        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error("Authentication error: %s", e)
            return None

    def get_user_by_id(self, user_id: int) -> LocalUser | None:
        """Get a user by ID.

        Args:
            user_id: The user ID

        Returns:
            LocalUser or None if not found
        """
        try:
            with self._get_session() as session:
                user = (
                    session.query(LocalUser).filter(LocalUser.id == user_id).first()  # pyright: ignore[reportGeneralTypeIssues]
                )

                if user:
                    # Create a detached copy
                    session.expunge(user)

                return user
        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error("Failed to get user by ID: %s", e)
            return None

    def get_user_by_username(self, username: str) -> LocalUser | None:
        """Get a user by username.

        Args:
            username: The username

        Returns:
            LocalUser or None if not found
        """
        try:
            with self._get_session() as session:
                user = (
                    session.query(LocalUser).filter(LocalUser.username == username).first()  # pyright: ignore[reportGeneralTypeIssues]
                )

                if user:
                    session.expunge(user)

                return user
        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error("Failed to get user by username: %s", e)
            return None

    def list_users(self) -> list[LocalUser]:
        """List all users.

        Returns:
            List of LocalUser objects
        """
        try:
            with self._get_session() as session:
                users = (
                    session.query(LocalUser).order_by(LocalUser.username).all()  # pyright: ignore[reportGeneralTypeIssues]
                )

                # Detach all users
                for user in users:
                    session.expunge(user)

                return users
        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error("Failed to list users: %s", e)
            return []

    def change_password(
        self,
        username: str,
        old_password: str,
        new_password: str,
        revoke_api_tokens: bool = True,
    ) -> bool:
        """Change a user's password (requires old password).

        Args:
            username: The username
            old_password: Current password for verification
            new_password: New password to set
            revoke_api_tokens: Also end every API token of the user, in the
                same write (S7).

        Returns:
            True if password changed successfully
        """
        return (
            self.change_password_at(username, old_password, new_password, revoke_api_tokens)
            is not None
        )

    def change_password_at(
        self,
        username: str,
        old_password: str,
        new_password: str,
        revoke_api_tokens: bool = True,
    ) -> datetime | None:
        """Change a user's password and return the time every earlier session ended.

        Same as :meth:`change_password`.  The returned time is the new
        ``sessions_valid_after``: the caller stamps the browser's new login
        session with it, so an admin reset that commits after this change
        still ends that session (S7 implementation review, issue 1).

        Returns:
            The naive-UTC ``sessions_valid_after`` written, or None if the
            password was not changed.
        """
        try:
            with self._get_session() as session:
                # A disabled account cannot change its password (S7 design
                # review, issue 6).
                user = (
                    session.query(LocalUser)  # pyright: ignore[reportGeneralTypeIssues]
                    .filter(LocalUser.username == username, LocalUser.is_active.is_(True))
                    .first()
                )

                if not user:
                    return None

                # Verify old password
                verified_hash = user.password_hash
                if not self._verify_password(  # pyright: ignore[reportArgumentType]
                    old_password, verified_hash
                ):
                    return None
                # Hashing takes ~0.3 s: done before the write lock is held.
                new_hash, _ = self._hash_password(new_password)

                # Lock first, then re-read: the row cannot change from here to
                # the commit, and the stamp below is later than any session
                # or token row already written (third review N3).
                session.rollback()
                _lock_for_write(session)
                user = (
                    session.query(LocalUser)  # pyright: ignore[reportGeneralTypeIssues]
                    .filter(LocalUser.username == username, LocalUser.is_active.is_(True))
                    .first()
                )
                if not user or user.password_hash != verified_hash:
                    return None  # changed, reset or disabled meanwhile

                # Set new password
                user.password_hash = new_hash  # pyright: ignore[reportAttributeAccessIssue]
                user.must_change_password = False  # pyright: ignore[reportAttributeAccessIssue]
                user.updated_at = datetime.now(UTC)  # pyright: ignore[reportAttributeAccessIssue]
                # Every earlier session ends in this same write (S7), with
                # the tokens those sessions minted; the caller starts a new
                # session for this browser.  So do all API tokens, unless the
                # user chose to keep them.
                ended_at = _utcnow()
                user.sessions_valid_after = ended_at
                _end_login_session_rows(session, username, "password_changed", ended_at)
                if revoke_api_tokens:
                    user.tokens_valid_after = ended_at
                    _revoke_api_token_rows(session, username)

                session.commit()

                # nosemgrep: python-logger-credential-disclosure -- logs a username, not a secret
                logger.info("Password changed for user '%s'", username)
                return ended_at

        except Exception as e:  # pylint: disable=broad-exception-caught
            # nosemgrep: python-logger-credential-disclosure -- logs the database error (bound values hidden), not a secret
            logger.error("Failed to change password: %s", e)
            return None

    def reset_password(self, username: str, admin_username: str) -> str | None:
        """Reset a user's password (admin action).

        Args:
            username: The username to reset
            admin_username: The admin performing the reset

        Returns:
            The new temporary password, or None if failed
        """
        # Generate new temporary password (hashing ~0.3 s, before the lock)
        temp_password = self._generate_temp_password()
        try:
            new_hash, _ = self._hash_password(temp_password)
            with self._get_session() as session:
                # Lock before reading the clock (third review N3).
                _lock_for_write(session)
                user = (
                    session.query(LocalUser).filter(LocalUser.username == username).first()  # pyright: ignore[reportGeneralTypeIssues]
                )

                if not user:
                    return None

                user.password_hash = new_hash  # pyright: ignore[reportAttributeAccessIssue]
                user.must_change_password = True  # pyright: ignore[reportAttributeAccessIssue]
                user.updated_at = datetime.now(UTC)  # pyright: ignore[reportAttributeAccessIssue]
                # Ends every session and API token of the user in the same
                # write (S7), so no second write can fail and leave them valid.
                ended_at = _utcnow()
                user.sessions_valid_after = ended_at
                user.tokens_valid_after = ended_at
                _end_login_session_rows(session, username, "password_reset", ended_at)
                _revoke_api_token_rows(session, username)

                session.commit()

                # nosemgrep: python-logger-credential-disclosure -- logs two usernames, not a secret
                logger.info("Password reset for user '%s' by admin '%s'", username, admin_username)
                return temp_password

        except Exception as e:  # pylint: disable=broad-exception-caught
            # nosemgrep: python-logger-credential-disclosure -- logs the database error (bound values hidden), not a secret
            logger.error("Failed to reset password: %s", e)
            return None

    def set_admin(self, username: str, is_admin: bool, admin_username: str) -> bool:
        """Set or remove admin status for a user.

        Args:
            username: The username to modify
            is_admin: New admin status
            admin_username: The admin performing the action

        Returns:
            True if successful
        """
        try:
            with self._get_session() as session:
                user = (
                    session.query(LocalUser).filter(LocalUser.username == username).first()  # pyright: ignore[reportGeneralTypeIssues]
                )

                if not user:
                    return False

                user.is_admin = is_admin  # pyright: ignore[reportAttributeAccessIssue]
                user.updated_at = datetime.now(UTC)  # pyright: ignore[reportAttributeAccessIssue]

                session.commit()

                action = "granted admin to" if is_admin else "removed admin from"
                logger.info("Admin '%s' %s user '%s'", admin_username, action, username)
                return True

        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error("Failed to set admin status: %s", e)
            return False

    def set_vex_author(self, username: str, is_vex_author: bool, admin_username: str) -> bool:
        """Grant or remove the VEX-author role (threat model T7).

        Takes effect on the user's next request: VEX-author status is read
        from this store every time, never from a token.

        Args:
            username: The username to modify
            is_vex_author: New VEX-author status
            admin_username: The admin performing the action

        Returns:
            True if successful
        """
        try:
            with self._get_session() as session:
                user = session.query(LocalUser).filter(LocalUser.username == username).first()
                if not user:
                    return False
                user.is_vex_author = is_vex_author
                user.updated_at = datetime.now(UTC)
                session.commit()
                action = "granted VEX author to" if is_vex_author else "removed VEX author from"
                logger.info("Admin '%s' %s user '%s'", admin_username, action, username)
                return True
        except Exception:  # pylint: disable=broad-exception-caught
            logger.exception("Failed to set VEX-author status")
            return False

    def set_active(self, username: str, is_active: bool, admin_username: str) -> bool:
        """Enable or disable a user account.

        Args:
            username: The username to modify
            is_active: New active status
            admin_username: The admin performing the action

        Returns:
            True if successful
        """
        try:
            with self._get_session() as session:
                if not is_active:
                    _lock_for_write(session)  # before reading the clock (N3)
                user = (
                    session.query(LocalUser).filter(LocalUser.username == username).first()  # pyright: ignore[reportGeneralTypeIssues]
                )

                if not user:
                    return False

                user.is_active = is_active  # pyright: ignore[reportAttributeAccessIssue]
                user.updated_at = datetime.now(UTC)  # pyright: ignore[reportAttributeAccessIssue]
                if not is_active:
                    # Sessions and API tokens from before the disable stay
                    # dead even if the account is enabled again (S7).
                    # Decision (S7 implementation review, issue 2): before,
                    # re-enabling revived API tokens (S1 behaviour); an
                    # account is usually disabled for a leaver or a
                    # compromise, so its long-lived credentials must not come
                    # back with it.  The user mints new tokens.
                    ended_at = _utcnow()
                    user.sessions_valid_after = ended_at
                    user.tokens_valid_after = ended_at
                    _end_login_session_rows(session, username, "user_disabled", ended_at)
                    _revoke_api_token_rows(session, username)

                session.commit()

                action = "enabled" if is_active else "disabled"
                logger.info("Admin '%s' %s user '%s'", admin_username, action, username)
                return True

        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error("Failed to set active status: %s", e)
            return False

    def delete_user(self, username: str, admin_username: str) -> bool:
        """Delete a user account.

        Args:
            username: The username to delete
            admin_username: The admin performing the action

        Returns:
            True if successful
        """
        try:
            with self._get_session() as session:
                user = (
                    session.query(LocalUser).filter(LocalUser.username == username).first()  # pyright: ignore[reportGeneralTypeIssues]
                )

                if not user:
                    return False

                session.delete(user)
                _end_login_session_rows(session, username, "user_deleted", _utcnow())
                # The user's API tokens end in the same transaction (S7
                # implementation review, issue 2).  A user recreated with the
                # same name gets a new tokens_valid_after, so these could not
                # come back even without this.
                _revoke_api_token_rows(session, username)
                session.commit()

                logger.info("Admin '%s' deleted user '%s'", admin_username, username)
                return True

        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error("Failed to delete user: %s", e)
            return False

    def invalidate_all_sessions(self) -> int:
        """Sign every local user out: one ``UPDATE`` (S7 design §11 issue 7).

        Returns:
            The number of users updated.

        Raises:
            UserStorageError: If the write fails.
        """
        try:
            with self._get_session() as session:
                result = session.execute(update(LocalUser).values(sessions_valid_after=_utcnow()))
                session.commit()
                return int(getattr(result, "rowcount", 0) or 0)
        except Exception as e:
            logger.exception("Failed to invalidate all sessions")
            raise UserStorageError("Failed to invalidate sessions") from e

    def update_user(
        self,
        username: str,
        email: str | None = None,
        display_name: str | None = None,
    ) -> bool:
        """Update user profile information.

        Args:
            username: The username to update
            email: New email (or None to keep current)
            display_name: New display name (or None to keep current)

        Returns:
            True if successful
        """
        try:
            with self._get_session() as session:
                user = (
                    session.query(LocalUser).filter(LocalUser.username == username).first()  # pyright: ignore[reportGeneralTypeIssues]
                )

                if not user:
                    return False

                if email is not None:
                    user.email = email  # pyright: ignore[reportAttributeAccessIssue]
                if display_name is not None:
                    user.display_name = display_name  # pyright: ignore[reportAttributeAccessIssue]

                user.updated_at = datetime.now(UTC)  # pyright: ignore[reportAttributeAccessIssue]

                session.commit()

                logger.info("Updated profile for user '%s'", username)
                return True

        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.error("Failed to update user: %s", e)
            return False


# Singleton instance
_user_storage: UserStorageService | None = None


def get_user_storage() -> UserStorageService:
    """Get the user storage service singleton."""
    global _user_storage  # pylint: disable=global-statement
    if _user_storage is None:
        _user_storage = UserStorageService()
    return _user_storage


def reset_user_storage() -> None:
    """Reset the user storage singleton (useful for testing)."""
    global _user_storage  # pylint: disable=global-statement
    _user_storage = None
