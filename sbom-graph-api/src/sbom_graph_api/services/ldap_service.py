"""LDAP authentication service for user validation.

This module provides LDAP authentication functionality for validating
user credentials against an LDAP directory server.
"""

import enum
import logging
from dataclasses import dataclass, field
from typing import Any

from ldap3 import ALL, BASE, NONE, SUBTREE, Connection, Server
from ldap3.core.exceptions import (
    LDAPBusyResult,
    LDAPCommunicationError,
    LDAPException,
    LDAPNoSuchObjectResult,
    LDAPReferralError,
    LDAPResponseTimeoutError,
    LDAPUnavailableResult,
)
from ldap3.operation.search import parse_filter
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import escape_rdn, parse_dn

from sbom_graph_api.config import LDAPConfig, get_config

logger = logging.getLogger(__name__)

# Errors during a status read that mean the directory itself is not
# answering, for every user, so they may trip the per-worker circuit breaker
# (S7 third review N1): socket and session errors, a response timeout, and
# the busy / unavailable result codes.  Any other result is about one entry.
_DIRECTORY_DOWN_ERRORS: tuple[type[BaseException], ...] = (
    LDAPCommunicationError,
    LDAPResponseTimeoutError,
    LDAPBusyResult,
    LDAPUnavailableResult,
    OSError,
)


# Read in the per-request BASE read with memberOf (S7 round 4).  Disable
# markers (H1): Active Directory userAccountControl bit 0x2 (ACCOUNTDISABLE),
# 389-DS / Red Hat DS nsAccountLock=TRUE, OpenLDAP ppolicy
# pwdAccountLockedTime (any value means locked).  An absent attribute means
# "not disabled", so no configuration is needed.  Immutable identifiers
# (M1): entryUUID (RFC 4530) or objectGUID (AD); the DN otherwise.
_STATUS_ATTRIBUTES = [
    "memberOf",
    "userAccountControl",
    "nsAccountLock",
    "pwdAccountLockedTime",
    "entryUUID",
    "objectGUID",
]
_AD_ACCOUNTDISABLE = 0x2


def _entry_attributes(entry: Any) -> dict[str, list[Any]]:
    """An ldap3 entry's attributes, keyed by lower-cased name; absent ones are empty lists."""
    raw = getattr(entry, "entry_attributes_as_dict", None)
    if not isinstance(raw, dict):
        return {}
    return {str(name).lower(): list(values or []) for name, values in raw.items()}


def _account_disabled(attrs: dict[str, list[Any]]) -> bool:
    """Whether any built-in disable marker is set on the entry (H1)."""
    for value in attrs.get("useraccountcontrol", []):
        try:
            if int(value) & _AD_ACCOUNTDISABLE:
                return True
        except (TypeError, ValueError):
            return True  # an unreadable flag word: fail closed
    if any(str(v).strip().lower() == "true" for v in attrs.get("nsaccountlock", [])):
        return True
    return bool(attrs.get("pwdaccountlockedtime"))


def _entry_identifier(attrs: dict[str, list[Any]], entry_dn: str) -> str:
    """The entry's immutable identifier: entryUUID, else objectGUID, else its DN (M1)."""
    for name, label in (("entryuuid", "entryUUID"), ("objectguid", "objectGUID")):
        values = attrs.get(name) or []
        if values:
            value = values[0]
            text_value = value.hex() if isinstance(value, bytes | bytearray) else str(value)
            return f"{label}:{text_value}"
    return f"dn:{entry_dn}"


def validate_ldap_config(config: LDAPConfig) -> None:
    """Refuse an LDAP configuration the per-request checks cannot use (S7 round 4).

    - ``LDAP_ACTIVE_FILTER`` must be a valid LDAP filter (H1).
    - ``LDAP_USER_DN_TEMPLATE`` must give a DN unless ``LDAP_SEARCH_FILTER``
      can find the entry at login, because the per-request check reads the
      entry by DN (L2).

    Raises:
        RuntimeError: With a fixed message naming the setting.
    """
    if config.active_filter:
        try:
            parse_filter(config.active_filter, None, False, False, None, False)
        except Exception as exc:  # noqa: BLE001 - any parse failure is a bad setting
            raise RuntimeError("LDAP_ACTIVE_FILTER is not a valid LDAP filter") from exc
    if not _template_is_dn(config.user_dn_template) and not config.search_filter.strip():
        raise RuntimeError(
            "LDAP_USER_DN_TEMPLATE does not give a DN and LDAP_SEARCH_FILTER is empty, "
            "so the user's entry cannot be found for the per-request check"
        )


def _template_is_dn(template: str) -> bool:
    """Whether ``LDAP_USER_DN_TEMPLATE`` gives a DN (not a UPN or DOMAIN\\user)."""
    try:
        parse_dn(template.format(username="probe"))
    except Exception:  # pylint: disable=broad-exception-caught
        return False
    return True


def _unbind_quietly(conn: Connection) -> None:
    """Close a lookup connection; a failure to close does not change the answer."""
    try:
        conn.unbind()
    except Exception:  # pylint: disable=broad-exception-caught
        logger.debug("LDAP unbind after a status lookup failed", exc_info=True)


@dataclass
class LDAPUser:
    """Represents an authenticated LDAP user."""

    username: str
    dn: str
    email: str | None = None
    display_name: str | None = None
    groups: list[str] | None = None
    is_admin: bool = False
    # Member of LDAP_VEX_AUTHOR_GROUPS at login (threat model T7).
    is_vex_author: bool = False
    # The directory entry this login belongs to (S7 round 4, M1/L2): its
    # immutable identifier and DN, read with the service bind.  Without a
    # service bind, ``dn:<bound DN>`` (or ``bind:<bound name>`` for a UPN
    # template) and that DN.  Recorded on the login session and on API tokens.
    entry_id: str | None = None
    entry_dn: str | None = None


class LDAPAuthenticationError(Exception):
    """Raised when LDAP authentication fails."""


class DirectoryState(enum.Enum):
    """What the directory said about a user (threat model S7, design §11 issue 1).

    ``UNKNOWN`` means the directory could not be asked or gave an unusable
    answer.  It is never treated as "user gone": no revocation is written
    from it, and callers fall back to the last ``ACTIVE`` answer for at most
    ``LDAP_STATUS_STALE_SECONDS``.
    """

    ACTIVE = "active"
    NOT_PERMITTED = "not_permitted"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class DirectoryStatus:
    """A user's directory state and, when the entry was read, its group names."""

    state: DirectoryState
    groups: tuple[str, ...] = field(default=())
    # The entry's immutable identifier and DN when it was read (S7 round 4).
    entry_id: str | None = None
    entry_dn: str | None = None
    # True when ``UNKNOWN`` came from not reaching the directory (connect or
    # service-bind failure, socket or session error, timeout, busy or
    # unavailable), as opposed to an answer about this one entry.  Only an
    # unreachable directory trips the per-worker circuit breaker (S7
    # implementation review, issue 7; third review N1).
    unreachable: bool = False


def groups_permit_login(config: LDAPConfig, group_names: list[str] | tuple[str, ...]) -> bool:
    """Whether ``group_names`` satisfy the sign-in group rules.

    The one rule for both login and the per-request status check, so the two
    cannot drift (S7 design §11 issue 13).  With
    ``LDAP_REQUIRE_GROUP_MEMBERSHIP=true`` the user must be in one of
    ``LDAP_ADMIN_GROUPS`` + ``LDAP_USER_GROUPS`` (or, when both are empty,
    ``LDAP_ALLOWED_GROUPS``, which ``LDAP_REQUIRED_GROUP`` populates).
    Otherwise only the legacy ``LDAP_REQUIRED_GROUP``, when set, applies.

    Args:
        config: The LDAP configuration.
        group_names: The user's group CNs.

    Returns:
        True if the user may sign in.
    """
    names = set(group_names)
    if config.require_group_membership:
        allowed = set(config.admin_groups + config.user_groups) or set(config.allowed_groups)
        return not allowed or bool(names & allowed)
    if config.required_group:
        return config.required_group in names
    return True


class LDAPService:
    """Service for authenticating users against an LDAP server."""

    def __init__(self, config: LDAPConfig | None = None):
        """Initialize LDAP service with configuration.

        Args:
            config: LDAP configuration. If None, loads from environment.
        """
        self.config = config or get_config().ldap
        self._server: Server | None = None
        self._lookup_server: Server | None = None

    def _get_server(self) -> Server:
        """Get or create LDAP server connection."""
        if self._server is None:
            # connect_timeout bounds a hung directory (S7 design §11 issue 9).
            self._server = Server(
                self.config.server,
                port=self.config.port,
                use_ssl=self.config.use_ssl,
                get_info=ALL,
                connect_timeout=self.config.connect_timeout,
            )
        return self._server

    def _get_lookup_server(self) -> Server:
        """The server object for service-bind status lookups.

        ``get_info=NONE``: the lookups read one attribute by name, so they
        need neither the root DSE nor the schema, which ``get_info=ALL``
        would read again on every bind (S7 implementation review, issue 7).
        """
        if self._lookup_server is None:
            self._lookup_server = Server(
                self.config.server,
                port=self.config.port,
                use_ssl=self.config.use_ssl,
                get_info=NONE,
                connect_timeout=self.config.connect_timeout,
            )
        return self._lookup_server

    def _user_dn(self, username: str) -> str:
        """The DN login binds to: ``LDAP_USER_DN_TEMPLATE`` with the RDN-escaped username."""
        # Escape RDN special chars (CWE-90): the username is attacker-
        # controlled and interpolated into the DN, so a value like
        # `alice,cn=admin` could otherwise alter the DN structure.
        # ldap3's escape_rdn puts a backslash before a raw NUL; RFC 4514
        # wants the hex pair \00 (S7 implementation review, issue 10).
        escaped = escape_rdn(username).replace("\\\x00", "\\00")
        return self.config.user_dn_template.format(username=escaped)

    def authenticate(self, username: str, password: str) -> LDAPUser | None:
        """Authenticate a user against the LDAP server.

        Args:
            username: The username to authenticate
            password: The user's password

        Returns:
            LDAPUser object if authentication succeeds, None otherwise

        Raises:
            LDAPAuthenticationError: If there's an error during authentication
        """
        if not self.config.enabled:
            raise LDAPAuthenticationError("LDAP authentication is not enabled")

        if not username or not password:
            return None

        try:
            server = self._get_server()

            # Build user DN from template (RDN-escaped, see _user_dn). The
            # search *filter* is escaped separately in _get_user_info via
            # escape_filter_chars.
            user_dn = self._user_dn(username)

            # Attempt to bind with user credentials
            conn = Connection(
                server,
                user=user_dn,
                password=password,
                auto_bind=True,
                raise_exceptions=True,
                receive_timeout=self.config.receive_timeout,
            )

            # Get user attributes (including groups from memberOf attribute).
            # Email, display name and group names are personal data: only
            # counts are logged (S7 round 4, L1).
            user_info = self._get_user_info(conn, username)

            # Get groups from memberOf attribute and extract CNs from full DNs
            groups = user_info.get("groups", [])
            group_names = self._extract_group_names(groups)
            logger.debug("LDAP user %s has %d groups", username, len(group_names))

            # Determine admin status based on admin groups
            is_admin = False
            if self.config.admin_groups:
                is_admin = bool(set(group_names) & set(self.config.admin_groups))
                if is_admin:
                    logger.info("User %s granted admin via an admin group", username)

            is_vex_author = bool(set(group_names) & set(self.config.vex_author_groups))

            # Group rules shared with the per-request status check (S7).
            if not groups_permit_login(self.config, group_names):
                logger.warning(
                    "User not in an allowed group (checked %d user groups)", len(group_names)
                )
                conn.unbind()
                return None

            conn.unbind()

            entry_id, entry_dn = None, None
            if not (self.config.bind_dn and self.config.bind_password):
                # No service bind: nothing can read the entry, so the
                # identity is the bound name.  It marks credentials minted
                # after the upgrade (maintainer decision 2026-12-30: LDAP
                # API tokens without an identity are refused).
                if _template_is_dn(self.config.user_dn_template):
                    entry_id, entry_dn = f"dn:{user_dn}", user_dn
                else:
                    entry_id = f"bind:{user_dn}"
            else:
                # The entry the per-request check will read (M1, L2): the
                # bound DN when the template gives one, else the entry the
                # search filter found.  Read now with the service bind, the
                # same read as every request, so the identifiers agree.
                entry_dn = user_dn if _template_is_dn(self.config.user_dn_template) else None
                entry_dn = entry_dn or user_info.get("entry_dn")
                if not entry_dn:
                    logger.warning("LDAP login refused: the user's entry could not be found")
                    return None
                status = self.lookup_user_status(username, entry_dn=entry_dn)
                if status.state is not DirectoryState.ACTIVE:
                    logger.warning("LDAP login refused: the directory does not permit the user")
                    return None
                entry_id, entry_dn = status.entry_id, status.entry_dn or entry_dn

            return LDAPUser(
                username=username,
                dn=user_dn,
                email=user_info.get("email"),
                display_name=user_info.get("display_name"),
                groups=group_names,
                is_admin=is_admin,
                is_vex_author=is_vex_author,
                entry_id=entry_id,
                entry_dn=entry_dn,
            )

        except LDAPException as e:
            logger.warning("LDAP authentication failed for user %s: %s", username, e)
            return None
        except Exception as e:
            logger.error("Unexpected error during LDAP authentication: %s", e)
            raise LDAPAuthenticationError(f"Authentication error: {e}") from e

    def lookup_is_admin(self, username: str) -> bool | None:
        """Look up a user's current admin status with the service account.

        Used to resolve admin rights at request time (threat model E3), so a
        user removed from an admin group loses admin even on tokens issued
        before.  Binds as ``LDAP_BIND_DN`` and reads the user's ``memberOf``.

        Args:
            username: The username to look up.

        Returns:
            True or False when the directory answered, or None when it could
            not be asked (no service bind configured, or an LDAP error).
            Callers must treat None as "not admin".
        """
        return self._lookup_membership(username, self.config.admin_groups, "admin")

    def lookup_is_vex_author(self, username: str) -> bool | None:
        """Look up whether a user is in ``LDAP_VEX_AUTHOR_GROUPS`` now (T7).

        Same contract as :meth:`lookup_is_admin`.  With no VEX-author group
        configured the answer is False, so only admins may write VEX.

        Args:
            username: The username to look up.

        Returns:
            True or False when the directory answered, or None when it could
            not be asked.  Callers must treat None as "not a VEX author".
        """
        return self._lookup_membership(username, self.config.vex_author_groups, "VEX author")

    def _lookup_membership(self, username: str, wanted: list[str], role: str) -> bool | None:
        """Whether ``username`` is in any of ``wanted``, via the service bind.

        Built on :meth:`lookup_user_status`, so roles are read from the same
        entry login binds to.  A user the directory does not permit holds no
        role; an ``UNKNOWN`` answer is None.
        """
        if not (self.config.enabled and self.config.bind_dn and self.config.bind_password):
            return None
        if not username or not wanted:
            return False if username else None
        status = self.lookup_user_status(username)
        if status.state is DirectoryState.UNKNOWN:
            logger.warning("LDAP %s lookup failed; treating user as not %s", role, role)
            return None
        if status.state is DirectoryState.NOT_PERMITTED:
            return False
        return bool(set(status.groups) & set(wanted))

    def lookup_user_status(self, username: str, entry_dn: str | None = None) -> DirectoryStatus:
        """Whether ``username`` may still use the system, via the service bind (S7).

        Reads exactly one entry: a BASE-scope read of ``entry_dn`` (the DN
        recorded at login, S7 round 4 L2) or, without one, of the DN built
        from ``LDAP_USER_DN_TEMPLATE`` (not a ``search_filter`` search, which
        could name another entry).  The read's filter is ``LDAP_ACTIVE_FILTER``
        when set.  The group rules are those of login
        (:func:`groups_permit_login`); any built-in disable marker
        (:func:`_account_disabled`) means not permitted.

        Args:
            username: The username the credential names.
            entry_dn: The entry DN recorded on the credential, if any.

        Returns:
            ``ACTIVE`` with the user's groups and the entry's identifier and
            DN; ``NOT_PERMITTED`` when the entry is gone (``noSuchObject`` or
            a successful read with no entry, which includes an entry that
            does not match ``LDAP_ACTIVE_FILTER``), disabled or outside the
            allowed groups; ``UNKNOWN`` for no service bind, no usable DN, any
            other error, a non-success result or more than one entry.  Never
            raises.
        """
        if not (self.config.enabled and self.config.bind_dn and self.config.bind_password):
            return DirectoryStatus(DirectoryState.UNKNOWN)
        if not username:
            return DirectoryStatus(DirectoryState.NOT_PERMITTED)
        # The DN recorded at login (L2); else the template's, if it is a DN.
        read_dn = entry_dn
        if read_dn is None and _template_is_dn(self.config.user_dn_template):
            read_dn = self._user_dn(username)
        if read_dn is None:
            logger.warning("LDAP status lookup has no DN for this credential; state unknown")
            return DirectoryStatus(DirectoryState.UNKNOWN)
        try:
            conn = Connection(
                self._get_lookup_server(),
                user=self.config.bind_dn,
                password=self.config.bind_password,
                auto_bind=True,
                raise_exceptions=True,
                receive_timeout=self.config.receive_timeout,
            )
        except Exception:  # pylint: disable=broad-exception-caught
            # Connecting or the service bind failed: that fails for every user
            # alike, so it counts as unreachable (third review N1).
            logger.warning(
                "LDAP directory unreachable (connect or service bind failed); state unknown",
                exc_info=True,
            )
            return DirectoryStatus(DirectoryState.UNKNOWN, unreachable=True)
        try:
            # LDAP_ACTIVE_FILTER, when set, must match the entry (H1): a
            # successful BASE read with no entry is "not permitted" below.
            conn.search(
                search_base=read_dn,
                search_filter=self.config.active_filter or "(objectClass=*)",
                search_scope=BASE,
                attributes=_STATUS_ATTRIBUTES,
            )
            entries = list(conn.entries)
            result = conn.result
        except LDAPNoSuchObjectResult:
            return DirectoryStatus(DirectoryState.NOT_PERMITTED)
        except LDAPReferralError:
            # A referral is about this entry (and a subclass of the
            # communication errors below), so it is caught first.
            logger.warning("LDAP status lookup got a referral; this user's state unknown")
            return DirectoryStatus(DirectoryState.UNKNOWN)
        except _DIRECTORY_DOWN_ERRORS:
            logger.warning("LDAP directory unreachable during lookup; state unknown", exc_info=True)
            return DirectoryStatus(DirectoryState.UNKNOWN, unreachable=True)
        except LDAPException:
            # A result about this one entry (insufficientAccessRights,
            # sizeLimitExceeded, invalidDNSyntax, ...): unknown for this user
            # only; the worker-wide breaker is not tripped (third review N1).
            logger.warning("LDAP status lookup failed for this entry; state unknown", exc_info=True)
            return DirectoryStatus(DirectoryState.UNKNOWN)
        except Exception:  # pylint: disable=broad-exception-caught
            logger.exception("Unexpected error in LDAP status lookup; directory state unknown")
            return DirectoryStatus(DirectoryState.UNKNOWN)
        finally:
            _unbind_quietly(conn)

        if len(entries) > 1:
            logger.warning("LDAP status lookup returned more than one entry; state unknown")
            return DirectoryStatus(DirectoryState.UNKNOWN)
        if not entries:
            # Only a read the server reported as successful means "gone".
            if isinstance(result, dict) and result.get("result") == 0:
                return DirectoryStatus(DirectoryState.NOT_PERMITTED)
            return DirectoryStatus(DirectoryState.UNKNOWN)
        entry = entries[0]
        attrs = _entry_attributes(entry)
        found_dn = getattr(entry, "entry_dn", None)
        found_dn = found_dn if isinstance(found_dn, str) and found_dn else read_dn
        identity = {"entry_id": _entry_identifier(attrs, found_dn), "entry_dn": found_dn}
        raw_groups = [str(g) for g in entry.memberOf] if getattr(entry, "memberOf", None) else []
        groups = tuple(self._extract_group_names(raw_groups))
        if _account_disabled(attrs):
            return DirectoryStatus(DirectoryState.NOT_PERMITTED, groups, **identity)
        if not groups_permit_login(self.config, groups):
            return DirectoryStatus(DirectoryState.NOT_PERMITTED, groups, **identity)
        return DirectoryStatus(DirectoryState.ACTIVE, groups, **identity)

    def _get_user_info(self, conn: Connection, username: str) -> dict[str, Any]:
        """Get additional user information from LDAP.

        Args:
            conn: Active LDAP connection
            username: The username to look up

        Returns:
            Dictionary with user attributes
        """
        user_info: dict[str, Any] = {}

        try:
            # Escape user-controlled input before inserting into LDAP filter
            safe_username = escape_filter_chars(username)
            search_filter = self.config.search_filter.format(username=safe_username)
            conn.search(
                search_base=self.config.base_dn,
                search_filter=search_filter,
                search_scope=SUBTREE,
                attributes=["mail", "displayName", "cn", "sn", "givenName", "memberOf"],
            )

            if conn.entries:
                entry = conn.entries[0]
                if len(conn.entries) == 1:
                    dn = getattr(entry, "entry_dn", None)
                    if isinstance(dn, str) and dn:
                        user_info["entry_dn"] = dn
                if hasattr(entry, "mail") and entry.mail:
                    user_info["email"] = str(entry.mail)
                if hasattr(entry, "displayName") and entry.displayName:
                    user_info["display_name"] = str(entry.displayName)
                elif hasattr(entry, "cn") and entry.cn:
                    user_info["display_name"] = str(entry.cn)
                if hasattr(entry, "memberOf") and entry.memberOf:
                    user_info["groups"] = [str(group) for group in entry.memberOf]

        except LDAPException as e:
            logger.warning("Failed to get user info from LDAP: %s", e)

        return user_info

    def _extract_group_names(self, groups: list[str]) -> list[str]:
        """Extract group names (CNs) from full DNs or return as-is if already names.

        Args:
            groups: List of group identifiers (may be full DNs or just names)

        Returns:
            List of group names (CNs extracted from DNs)

        Examples:
            - "CN=admins,OU=groups,DC=example,DC=com" -> "admins"
            - "admins" -> "admins"
        """
        names: list[str] = []
        for group in groups:
            if "=" in group:
                # Parse DN to extract CN
                # Handle both "CN=name,..." and "cn=name,..." formats
                parts = group.split(",")
                for part in parts:
                    part = part.strip()
                    if part.upper().startswith("CN="):
                        names.append(part[3:])  # Extract value after "CN="
                        break
                else:
                    # No CN found, use the whole string
                    names.append(group)
            else:
                # Already just a name
                names.append(group)
        return names

    def test_connection(self) -> bool:
        """Test LDAP server connectivity.

        Returns:
            True if connection successful, False otherwise
        """
        if not self.config.enabled:
            return False

        try:
            server = self._get_server()

            # Use bind credentials if provided, otherwise anonymous bind
            if self.config.bind_dn and self.config.bind_password:
                conn = Connection(
                    server,
                    user=self.config.bind_dn,
                    password=self.config.bind_password,
                    auto_bind=True,
                    receive_timeout=self.config.receive_timeout,
                )
            else:
                conn = Connection(
                    server, auto_bind=True, receive_timeout=self.config.receive_timeout
                )

            conn.unbind()
            return True

        except LDAPException as e:
            logger.error("LDAP connection test failed: %s", e)
            return False


# Singleton instance
_ldap_service: LDAPService | None = None


def get_ldap_service() -> LDAPService:
    """Get the LDAP service singleton."""
    global _ldap_service  # pylint: disable=global-statement
    if _ldap_service is None:
        _ldap_service = LDAPService()
    return _ldap_service


def reset_ldap_service() -> None:
    """Reset the LDAP service singleton (useful for testing)."""
    global _ldap_service  # pylint: disable=global-statement
    _ldap_service = None
