# PLAN: Migrate from python-ldap to ldap3

## 1. Motivation

`python-ldap` is a C-extension that requires OpenLDAP dev headers (`libldap2-dev`,
`libsasl2-dev`, `gcc`) to build. This is the single biggest installation friction
point — on Kali/Debian it means `sudo apt install` before `uv` can even resolve
the environment. `ldap3` is a **pure-Python** LDAP client with zero system
dependencies, making the tool installable with just `uv tool install` on any
platform.

Additionally, `ldap3` natively supports NTLM (Pass-the-Hash) and SASL/GSSAPI
(Kerberos) authentication, which would let us drop the impacket-LDAP fallback
path entirely for LDAP operations (impacket would still be needed for Kerberos
AS-REQ verification in `verify.py`).

## 2. Current State

### Dependency declaration
- `pyproject.toml` lists `python-ldap>=3.4.0` as a direct dependency
- `ldap3 2.9.1` is already in `uv.lock` as a transitive dependency of impacket

### Code surface using python-ldap
All usage is concentrated in **`golden_gmsa/ldap_utils.py`**:

| python-ldap API | Location | ldap3 equivalent |
|---|---|---|
| `ldap.initialize(uri)` | `_connect_simple()`, `get_root_dse()`, `_perform_ldap_search()` | `ldap3.Server(host, port, use_ssl, get_info=...)` |
| `conn.set_option(OPT_PROTOCOL_VERSION, 3)` | same | implicit (ldap3 is always LDAPv3) |
| `conn.set_option(OPT_REFERRALS, 0)` | same | `Server(..., get_info=NONE)` + `Connection(..., auto_referrals=False)` |
| `conn.set_option(OPT_NETWORK_TIMEOUT, 10)` | `_connect_simple()` | `Server(..., connect_timeout=10)` |
| `conn.set_option(OPT_X_TLS_REQUIRE_CERT, NEVER)` | `_connect_simple()` | `Tls(validate=ssl.CERT_NONE)` |
| `conn.simple_bind_s(dn, pw)` | `_connect_simple()` | `Connection(server, user=dn, password=pw, auto_bind=True)` |
| `conn.search_s("", SCOPE_BASE, filter)` | `get_root_dse()` | `conn.search("", search_scope=BASE, search_filter=filter, attributes=[...])` |
| `ldap.controls.SimplePagedResultsControl` | `_perform_ldap_search()` | `conn.extend.standard.paged_search(..., paged_size=100, generator=False)` |
| `conn.search_ext() / conn.result3()` | `_perform_ldap_search()` | replaced by `paged_search()` |
| `ldap.SCOPE_SUBTREE` / `ldap.SCOPE_BASE` | multiple | `ldap3.SUBTREE` / `ldap3.BASE` |
| `ldap.INVALID_CREDENTIALS` / `ldap.SERVER_DOWN` | `_connect_simple()` | `ldap3.core.exceptions.LDAPBindError` / `LDAPSocketOpenError` |
| `ldap.filter.escape_filter_chars()` | `get_root_dse()`, `_perform_ldap_search()` | `ldap3.utils.conv.escape_filter_chars()` |
| `conn.unbind_s()` | `disconnect()` | `conn.unbind()` |

### Dual-path complexity
`LdapConnection` currently has two backends:
1. **python-ldap** for simple password/anonymous auth (`_connect_simple`)
2. **impacket** for PTH/PTT/Kerberos (`_connect_advanced`, sets `_is_ldap3=True`)

`LdapUtils._perform_ldap_search()` then branches on `_is_ldap3` to use either
python-ldap paged search or impacket search. This dual-path is fragile and
hard to test.

### Data format contract
All consumers (`gmsa_account.py`, `root_key.py`, `msds_managed_password_id.py`)
expect search results as **`list[dict[str, list[bytes]]]`** — the python-ldap
format where each attribute maps to a list of raw byte values. ldap3 returns
`Entry` objects with typed values (str for most AD attributes, bytes for binary
like `objectSid`, `msKds-RootKeyData`). **A normalization layer is required**
to convert ldap3 entries into the existing `dict[str, list[bytes]]` shape so
that `gmsa_account.py`, `root_key.py`, and `msds_managed_password_id.py` need
**zero changes**.

### auth.py (already on ldap3)
`golden_gmsa/auth.py` already has `create_ldap3_connection()` using ldap3 for
NTLM/SIMPLE/Kerberos auth, but it is **not wired into the CLI** — `cli.py` uses
`LdapConnection` from `ldap_utils.py` exclusively. The ldap3 code in auth.py
can serve as a reference implementation.

## 3. Migration Strategy

### Phase 1: Add ldap3 as a direct dependency
- Add `ldap3>=2.9.1` to `pyproject.toml` dependencies
- Remove `python-ldap>=3.4.0`
- Run `uv lock` to update the lockfile
- Update README installation section (remove the `apt install libldap2-dev ...` step)

### Phase 2: Rewrite LdapConnection on ldap3
Replace both `_connect_simple()` and `_connect_advanced()` with a single
ldap3-based path:

```
LdapConnection.connect()
  ├── Build ldap3.Server(target, port, use_ssl, tls, connect_timeout=10, get_info=ALL)
  ├── Build ldap3.Connection with appropriate auth:
  │     ├── password  → SIMPLE, user="user@domain" or "DOMAIN\\user"
  │     ├── NTLM PTH  → NTLM, user="DOMAIN\\user", password="lm:nt"
  │     ├── Kerberos  → SASL + GSSAPI (ccache via KRB5CCNAME env), or
  │     │              AES key via ldap3 Kerberos SASL mechanism
  │     └── anonymous → no user/password
  └── auto_bind=True (raises on failure)
```

Key decisions:
- **Keep the `LdapConnection` class interface identical** (`connect()`,
  `disconnect()`, `.conn` attribute, `.domain`, etc.) so `cli.py` needs no changes
- **Unify the backend**: drop the impacket-LDAP path for LDAP operations.
  Impacket stays as a dependency only for `verify.py` (Kerberos AS-REQ)
- **NTLM PTH**: ldap3's `NTLM` authentication mode takes `password="lmhash:nthash"`
  — this works natively, no impacket needed
- **Kerberos/ccache**: set `KRB5CCNAME` env var, use `SASL` + `KERBEROS` mechanism.
  Requires `gssapi` system library for the SASL bind — document this as an
  optional extra (`pip install ldap3[gssapi]` or system `libkrb5-dev`).
  Alternative: keep impacket-LDAP as a fallback for Kerberos-only edge cases
  during a transition period

### Phase 3: Rewrite LdapUtils search methods on ldap3
- `_perform_ldap_search()`: use `conn.extend.standard.paged_search()` with
  `paged_size=100`, then normalize each entry to `dict[str, list[bytes]]`
- `get_root_dse()`: use `conn.search("", BASE, "(objectClass=*)", attributes=["*"])`
  then normalize; cache on the connection object as before
- Remove `_perform_ldap3_search()` (the impacket-specific branch)
- Remove all `import ldap` / `ldap.filter` / `ldap.controls` references

### Phase 4: Normalization layer
Add a helper in `ldap_utils.py`:

```python
def _entry_to_dict(entry) -> dict[str, list[bytes]]:
    """Convert an ldap3 Entry to the python-ldap-compatible dict[str, list[bytes]]."""
    result = {}
    for attr_name in entry.entry_attributes:
        values = entry[attr_name].raw_values  # always list[bytes]
        result[attr_name] = values
    return result
```

Using `raw_values` (not `.values`) ensures binary attributes like `objectSid`
and `msKds-RootKeyData` come through as `bytes`, matching what
`root_key.py` and `msds_managed_password_id.py` expect.

### Phase 5: Cleanup
- Delete `auth.py`'s `create_impacket_ldap_connection()` or mark deprecated
- Remove `_is_ldap3` flag and all branches on it
- Update `__init__.py` exports if needed
- Update README (remove compiled-deps install step, mention gssapi optional extra)

## 4. Testing Plan

1. **Unit**: mock ldap3 Connection, verify `_entry_to_dict()` produces correct
   `dict[str, list[bytes]]` for mixed str/bytes attributes
2. **Integration** (requires a test AD or lab):
   - `gmsainfo` with password auth
   - `gmsainfo` with `--nt-hash` (PTH)
   - `gmsainfo` with `--ccache` (PTT)
   - `kdsinfo` (config partition search)
   - `compute` online (domain partition search for password ID)
   - paged search with >100 results (verifies paged_search loop)
3. **Regression**: compare output of all commands before/after migration
   against the same DC — must be byte-identical

## 5. Risks & Mitigations

| Risk | Mitigation |
|---|---|
| ldap3 Kerberos SASL needs system `gssapi`/`libkrb5-dev` | Document as optional; keep impacket-LDAP fallback for Kerberos during transition |
| ldap3 paged_search behavior differs from python-ldap controls | Test with >100 gMSA accounts; verify all pages fetched |
| Binary attribute encoding differences | Use `raw_values` exclusively; test `objectSid` and `msKds-RootKeyData` parsing |
| `get_info=ALL` triggers extra RootDSE/DSE searches on connect | Use `get_info=SCHEMA` or `NONE` + manual RootDSE fetch to control round-trips |
| Performance regression (ldap3 is pure Python, slower) | Benchmark; for this tool's query volume (a handful of LDAP searches per run) impact is negligible |

## 6. Rollout Steps

1. Branch: `migrate/ldap3`
2. Phase 1 (deps) → commit
3. Phase 2 (LdapConnection) → commit
4. Phase 3 (LdapUtils + normalization) → commit
5. Phase 4 (tests) → commit
6. Phase 5 (cleanup + README) → commit
7. Integration test against lab DC
8. Merge to main, release as v0.2.0
