"""
Utilities for LDAP operations with Active Directory.

Uses ldap3 (pure Python) instead of python-ldap (C extension) so the
package installs without system OpenLDAP dev headers.
"""

import logging
import os
import socket
import ssl
from typing import Any

from ldap3 import (
    ALL,
    BASE,
    KERBEROS,
    NTLM,
    SASL,
    SIMPLE,
    SUBTREE,
    Connection,
    Server,
    Tls,
)
from ldap3.core.exceptions import LDAPBindError, LDAPSocketOpenError
from ldap3.utils.conv import escape_filter_chars

logger = logging.getLogger(__name__)

_EMPTY_LM_HASH = "aad3b435b51404eeaad3b435b51404ee"


def _entry_to_dict(entry) -> dict[str, list[bytes]]:
    """Convert an ldap3 result to the legacy dict[str, list[bytes]] format.

    Accepts either an ldap3 Entry object (from conn.entries) or a raw
    response dict (from conn.response / paged_search), using raw byte
    values so binary attributes (objectSid, msKds-RootKeyData, ...) come
    through as bytes, matching what gmsa_account / root_key /
    msds_managed_password_id expect.
    """
    # Raw response dict from paged_search / conn.response
    if isinstance(entry, dict):
        raw = entry.get("raw_attributes") or {}
        return {k: list(v) for k, v in raw.items()}

    # ldap3 Entry object from conn.entries
    result: dict[str, list[bytes]] = {}
    for attr_name in entry.entry_attributes:
        attr = entry[attr_name]
        result[attr_name] = list(attr.raw_values) if attr.raw_values else []
    return result


class LdapConnection:
    """
    Class to manage LDAP connection with credentials.
    Supports: Password, Pass-the-Hash (PTH), Pass-the-Ticket (PTT)
    """

    def __init__(
        self,
        domain: str,
        username: str | None = None,
        password: str | None = None,
        use_ssl: bool = False,
        dc_ip: str | None = None,
        nt_hash: str | None = None,
        lm_hash: str | None = None,
        aes_key: str | None = None,
        ccache: str | None = None,
        use_kerberos: bool = False,
    ):
        """
        Initialize LDAP connection.

        Args:
            domain: Domain name (FQDN)
            username: Username (format: user@domain.com or DOMAIN\\user)
            password: Password
            use_ssl: Use LDAPS (port 636)
            dc_ip: Domain controller IP address (optional)
            nt_hash: NT hash for Pass-the-Hash
            lm_hash: LM hash for Pass-the-Hash (optional)
            aes_key: AES key for Kerberos
            ccache: Kerberos ccache file for Pass-the-Ticket
            use_kerberos: Force Kerberos usage
        """
        # Normalize the domain to lowercase (case-insensitive)
        self.domain = domain.lower() if domain else domain
        self.username = username
        self.password = password
        self.use_ssl = use_ssl
        self.dc_ip = dc_ip
        self.nt_hash = nt_hash
        self.lm_hash = lm_hash
        self.aes_key = aes_key
        self.ccache = ccache
        self.use_kerberos = use_kerberos
        self.conn: Connection | None = None
        self._root_dse_cache: dict[str, list[bytes]] | None = None

    def connect(self):
        """Establish LDAP connection via ldap3."""
        target = self.dc_ip if self.dc_ip else self.domain

        # When using Kerberos, GSSAPI derives the service SPN from the
        # target host (ldap/<host>@REALM). An IP address produces an SPN
        # the KDC does not know ("Server not found in Kerberos database").
        # Resolve the IP to its FQDN via reverse DNS so the SPN matches.
        if (self.use_kerberos or self.aes_key or self.ccache) and self.dc_ip:
            resolved = self._reverse_dns(self.dc_ip)
            if resolved:
                logger.info(f"Kerberos: using DC hostname {resolved} (from {self.dc_ip}) for SPN")
                target = resolved
            else:
                logger.warning(
                    f"Kerberos: could not reverse-resolve {self.dc_ip}; "
                    "falling back to domain name for SPN"
                )
                target = self.domain

        port = 636 if self.use_ssl else 389

        tls = None
        if self.use_ssl:
            tls = Tls(validate=ssl.CERT_NONE)

        server = Server(
            target,
            port=port,
            use_ssl=self.use_ssl,
            tls=tls,
            get_info=ALL,
            connect_timeout=10,
        )

        logger.info(
            f"Connecting to {'ldaps' if self.use_ssl else 'ldap'}://{target}:{port}..."
        )

        try:
            self.conn = self._build_connection(server)
        except LDAPBindError:
            logger.error("Invalid credentials")
            raise Exception("Authentication failed: invalid credentials")
        except LDAPSocketOpenError:
            logger.error(f"Unable to reach server {target}")
            raise Exception(f"LDAP server unreachable: {target}")
        except Exception as ex:
            logger.error(f"LDAP connection error: {ex}")
            raise

    def _build_connection(self, server: Server) -> Connection:
        """Build and bind an ldap3 Connection based on the configured auth method."""
        # Pass-the-Hash (NTLM)
        if self.nt_hash:
            lm = self.lm_hash or _EMPTY_LM_HASH
            user = self._format_ntlm_user()
            logger.info(f"Authenticating via NTLM (PTH) as {user}...")
            return Connection(
                server,
                user=user,
                password=f"{lm}:{self.nt_hash}",
                authentication=NTLM,
                auto_bind=True,
                auto_referrals=False,
            )

        # Kerberos (ccache / AES key / forced)
        if self.use_kerberos or self.aes_key or self.ccache:
            if self.ccache:
                if os.path.exists(self.ccache):
                    os.environ["KRB5CCNAME"] = self.ccache
                    logger.info(f"Using Kerberos ccache: {self.ccache}")
                else:
                    logger.warning(f"Kerberos ccache not found: {self.ccache}")
            logger.info(f"Authenticating with Kerberos as {self.username}...")
            return Connection(
                server,
                authentication=SASL,
                sasl_mechanism=KERBEROS,
                auto_bind=True,
                auto_referrals=False,
            )

        # Simple password bind
        if self.username and self.password:
            bind_dn = self._format_bind_dn(self.username)
            logger.info(f"Authenticating with {bind_dn}...")
            return Connection(
                server,
                user=bind_dn,
                password=self.password,
                authentication=SIMPLE,
                auto_bind=True,
                auto_referrals=False,
            )

        # Anonymous
        logger.info("Anonymous connection...")
        return Connection(
            server,
            authentication=SIMPLE,
            auto_bind=True,
            auto_referrals=False,
        )

    def _format_bind_dn(self, username: str) -> str:
        """Format username as UPN for SIMPLE bind."""
        if "@" in username:
            return username
        elif "\\" in username:
            return username.split("\\")[1] + "@" + self.domain
        else:
            return username + "@" + self.domain

    def _format_ntlm_user(self) -> str:
        """Format username as DOMAIN\\user for NTLM bind."""
        if "\\" in self.username:
            return self.username
        return f"{self.domain}\\{self.username}"

    @staticmethod
    def _reverse_dns(ip: str) -> str | None:
        """Resolve an IP to its FQDN via reverse DNS. Returns None on failure."""
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            return hostname.lower()
        except (socket.herror, socket.gaierror, OSError):
            return None

    def disconnect(self):
        """Close LDAP connection."""
        if self.conn:
            try:
                self.conn.unbind()
                logger.info("LDAP connection closed")
            except Exception:
                pass

    def __enter__(self):
        """Context manager entry."""
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.disconnect()


class LdapUtils:
    """
    Utility class for LDAP operations with Active Directory.
    """

    # Global variable to store the current connection
    _current_connection: LdapConnection | None = None

    @staticmethod
    def set_connection(connection: LdapConnection):
        """
        Set the LDAP connection to use for all operations.

        Args:
            connection: LdapConnection instance
        """
        LdapUtils._current_connection = connection

    @staticmethod
    def get_connection() -> LdapConnection | None:
        """
        Return the current LDAP connection.

        Returns:
            LdapConnection instance or None
        """
        return LdapUtils._current_connection

    @staticmethod
    def find_in_config_partition(
        domain_fqdn: str, ldap_filter: str, attributes: list[str]
    ) -> list[dict[str, Any]]:
        """
        Search in the configuration partition.

        Args:
            domain_fqdn: Domain FQDN
            ldap_filter: LDAP filter
            attributes: List of attributes to retrieve

        Returns:
            List of search results

        Raises:
            Exception: If the search fails
        """
        config_naming_context = LdapUtils._get_config_naming_context(domain_fqdn)
        return LdapUtils._perform_ldap_search(
            domain_fqdn, config_naming_context, ldap_filter, attributes
        )

    @staticmethod
    def find_in_domain(
        domain_fqdn: str, ldap_filter: str, attributes: list[str]
    ) -> list[dict[str, Any]]:
        """
        Search in the domain.

        Args:
            domain_fqdn: Domain FQDN
            ldap_filter: LDAP filter
            attributes: List of attributes to retrieve

        Returns:
            List of search results

        Raises:
            Exception: If the search fails
        """
        default_naming_context = LdapUtils._get_default_naming_context(domain_fqdn)
        return LdapUtils._perform_ldap_search(
            domain_fqdn, default_naming_context, ldap_filter, attributes
        )

    @staticmethod
    def get_root_dse(domain_fqdn: str = None) -> dict[str, Any]:
        """
        Retrieve the RootDSE information.

        Args:
            domain_fqdn: Domain FQDN (optional if a connection is active)

        Returns:
            Dictionary containing the RootDSE information
        """
        try:
            conn_obj = LdapUtils._current_connection

            if conn_obj and conn_obj.conn:
                if conn_obj._root_dse_cache:
                    return conn_obj._root_dse_cache

                conn = conn_obj.conn
                conn.search(
                    "",
                    search_filter="(objectClass=*)",
                    search_scope=BASE,
                    attributes=["*"],
                )
                if conn.response:
                    conn_obj._root_dse_cache = _entry_to_dict(conn.response[0])
                    return conn_obj._root_dse_cache
                raise Exception("Unable to retrieve RootDSE information")
            else:
                if not domain_fqdn:
                    raise ValueError("domain_fqdn required if no active connection")

                target = escape_filter_chars(domain_fqdn)
                server = Server(target, get_info=ALL, connect_timeout=10)
                conn = Connection(server, auto_bind=True, auto_referrals=False)
                conn.search(
                    "",
                    search_filter="(objectClass=*)",
                    search_scope=BASE,
                    attributes=["*"],
                )
                result = _entry_to_dict(conn.response[0]) if conn.response else {}
                conn.unbind()

                if result:
                    return result
                raise Exception("Unable to retrieve RootDSE information")

        except Exception as ex:
            logger.error(f"Error retrieving RootDSE: {ex}")
            raise

    @staticmethod
    def get_current_domain() -> str:
        """
        Determine the current domain using system information or the active connection.

        Returns:
            Current domain name (normalized to lowercase)
        """
        try:
            conn_obj = LdapUtils._current_connection
            if conn_obj:
                return conn_obj.domain

            hostname = socket.getfqdn()
            if "." in hostname:
                domain = hostname.split(".", 1)[1]
                return domain.lower() if domain else domain

            return hostname.lower() if hostname else hostname

        except Exception as ex:
            logger.warning(f"Unable to determine the current domain: {ex}")
            return "localhost"

    @staticmethod
    def get_current_forest() -> str:
        """
        Determine the current forest.

        Returns:
            Current forest name
        """
        return LdapUtils.get_current_domain()

    @staticmethod
    def _get_default_naming_context(domain_name: str) -> str:
        """
        Retrieve the default naming context.

        Args:
            domain_name: Domain name

        Returns:
            Default naming context
        """
        root_dse = LdapUtils.get_root_dse(domain_name)

        for key in [
            "defaultNamingContext",
            "DefaultNamingContext",
            "defaultnamingcontext",
        ]:
            if root_dse.get(key):
                value = root_dse[key][0]
                if isinstance(value, bytes):
                    return value.decode("utf-8")
                return str(value)

        # Fallback: construct from domain name
        logger.warning(
            "defaultNamingContext not found in RootDSE, constructing from domain name"
        )
        return ",".join([f"DC={part}" for part in domain_name.split(".")])

    @staticmethod
    def _get_config_naming_context(domain_name: str) -> str:
        """
        Retrieve the configuration naming context.

        Args:
            domain_name: Domain name

        Returns:
            Configuration naming context
        """
        root_dse = LdapUtils.get_root_dse(domain_name)

        for key in [
            "configurationNamingContext",
            "ConfigurationNamingContext",
            "configurationnamingcontext",
        ]:
            if root_dse.get(key):
                value = root_dse[key][0]
                if isinstance(value, bytes):
                    return value.decode("utf-8")
                return str(value)

        # Fallback: construct from domain name
        logger.warning(
            "configurationNamingContext not found in RootDSE, constructing from domain name"
        )
        dc_parts = ",".join([f"DC={part}" for part in domain_name.split(".")])
        return f"CN=Configuration,{dc_parts}"

    @staticmethod
    def _perform_ldap_search(
        domain_fqdn: str, search_base: str, ldap_filter: str, attributes: list[str]
    ) -> list[dict[str, Any]]:
        """
        Perform a paged LDAP search via ldap3.

        Args:
            domain_fqdn: Domain FQDN
            search_base: Search base
            ldap_filter: LDAP filter
            attributes: List of attributes to retrieve

        Returns:
            List of search results in dict[str, list[bytes]] format

        Raises:
            Exception: If the search fails
        """
        try:
            conn_obj = LdapUtils._current_connection

            if conn_obj and conn_obj.conn:
                conn = conn_obj.conn
                should_close = False
            else:
                target = escape_filter_chars(domain_fqdn)
                server = Server(target, get_info=ALL, connect_timeout=10)
                conn = Connection(server, auto_bind=True, auto_referrals=False)
                should_close = True

            page_size = 100
            conn.extend.standard.paged_search(
                search_base,
                ldap_filter,
                search_scope=SUBTREE,
                attributes=attributes,
                paged_size=page_size,
                generator=False,
            )

            # paged_search(generator=False) populates conn.response with raw
            # dicts ({'dn': ..., 'raw_attributes': {attr: [bytes, ...]}})
            results = [
                _entry_to_dict(item)
                for item in conn.response
                if item.get("dn") and item.get("raw_attributes")
            ]

            if should_close:
                conn.unbind()

            if not results:
                logger.warning(f"No results found with LDAP filter: {ldap_filter}")
                return []

            return results

        except Exception as ex:
            logger.error(f"Error during LDAP search in {search_base}: {ex}")
            raise
