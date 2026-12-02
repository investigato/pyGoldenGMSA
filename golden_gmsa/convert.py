"""
Convert a base64 gMSA password blob to NTLM and Kerberos AES keys.

Python port of the Base64ToAes helper and the Aes256 class from the
GoldenDMSA C# tool (Helpers.cs / Cryptography.cs). The AES key derivation
implements the Kerberos string-to-key function defined by RFC 3961
(n-fold and key derivation) and RFC 3962 (PBKDF2-HMAC-SHA1, 4096
iterations by default).
"""

import base64
import hashlib

from Crypto.Cipher import AES
from Crypto.Hash import MD4

KERBEROS_DEFAULT_ITERATIONS = 4096
BLOCK_SIZE = 16


def password_blob_to_ntlm_hash(password_blob: bytes) -> str:
    """
    Computes the NTLM hash (MD4) of a password blob.

    Args:
        password_blob: Decoded gMSA password blob (256 bytes)

    Returns:
        Lowercase hex NTLM hash
    """
    nt_hash_obj = MD4.new()
    nt_hash_obj.update(password_blob)
    return nt_hash_obj.hexdigest()


def string_to_key_aes256(password: bytes, salt: str, parameters: bytes = None) -> bytes:
    """
    Derives a Kerberos AES-256 (aes256-cts-hmac-sha1-96) key.

    Args:
        password: Password bytes (UTF-8)
        salt: Principal salt string
        parameters: Optional 4-byte big-endian iteration count

    Returns:
        32-byte AES-256 key
    """
    return _string_to_key(password, salt, 32, 32, parameters)


def string_to_key_aes128(password: bytes, salt: str, parameters: bytes = None) -> bytes:
    """
    Derives a Kerberos AES-128 (aes128-cts-hmac-sha1-96) key.

    Args:
        password: Password bytes (UTF-8)
        salt: Principal salt string
        parameters: Optional 4-byte big-endian iteration count

    Returns:
        16-byte AES-128 key
    """
    return _string_to_key(password, salt, 16, 16, parameters)


def build_machine_salt(username: str, domain_name: str) -> str:
    """
    Builds the Kerberos machine-account salt used by AD for (g)MSA
    principals: UPPERDOMAIN + "host" + lowercase name-without-$ + "."
    + lowercased domain.

    Args:
        username: gMSA sAMAccountName (e.g. "svc_sql$", the "$" is optional)
        domain_name: Domain name (e.g. "lab.local")

    Returns:
        Salt string (e.g. "LAB.LOCALhostsvc_sql.lab.local")
    """
    pure_username = username.split("$")[0]
    return (
        domain_name.upper() + "host" + pure_username.lower() + "." + domain_name.lower()
    )


def password_blob_to_aes256_key(password_blob: bytes, salt: str) -> str:
    """
    Derives the Kerberos AES-256 key (hex) of a gMSA password blob.

    Args:
        password_blob: Decoded gMSA password blob (256 bytes)
        salt: Kerberos principal salt

    Returns:
        Lowercase hex AES-256 key
    """
    utf8_password = _password_blob_to_utf8(password_blob)
    return string_to_key_aes256(utf8_password, salt).hex()


def password_blob_to_aes128_key(password_blob: bytes, salt: str) -> str:
    """
    Derives the Kerberos AES-128 key (hex) of a gMSA password blob.

    Args:
        password_blob: Decoded gMSA password blob (256 bytes)
        salt: Kerberos principal salt

    Returns:
        Lowercase hex AES-128 key
    """
    utf8_password = _password_blob_to_utf8(password_blob)
    return string_to_key_aes128(utf8_password, salt).hex()


def _password_blob_to_utf8(password_blob: bytes) -> bytes:
    """Decodes a password blob as UTF-16 and re-encodes it as UTF-8.

    C# Encoding.Unicode.GetString replaces unpaired surrogates with
    U+FFFD; errors="replace" mirrors that behavior on the random
    256-byte KDF output.
    """
    utf16_password = password_blob.decode("utf-16le", errors="replace")
    return utf16_password.encode("utf-8")


def convert_password_blob(
    username: str, domain_name: str, password_b64: str
) -> dict:
    """
    Converts a base64 gMSA password blob to NTLM and Kerberos AES keys,
    replicating the C# Base64ToAes helper.

    The salt follows the machine account convention used by AD for
    (g)MSA principals: UPPERDOMAIN + "host" + lowercase name-without-$
    + "." + lowercased domain.

    Args:
        username: gMSA sAMAccountName, ending with "$" (e.g. "svc_sql$")
        domain_name: Domain name (e.g. "lab.local")
        password_b64: Base64 of the gMSA password blob as printed by compute

    Returns:
        Dict with keys: ntlm_hash, aes256_key, aes128_key (hex), salt
    """
    password_blob = base64.b64decode(password_b64)
    salt = build_machine_salt(username, domain_name)
    utf8_password = _password_blob_to_utf8(password_blob)

    return {
        "ntlm_hash": password_blob_to_ntlm_hash(password_blob),
        "aes256_key": string_to_key_aes256(utf8_password, salt).hex(),
        "aes128_key": string_to_key_aes128(utf8_password, salt).hex(),
        "salt": salt,
    }


def _string_to_key(
    password: bytes,
    salt: str,
    seed_size: int,
    key_size: int,
    parameters: bytes = None,
) -> bytes:
    """PBKDF2-HMAC-SHA1 followed by RFC 3961 key derivation."""
    iterations = KERBEROS_DEFAULT_ITERATIONS
    if parameters is not None and len(parameters) >= 4:
        iterations = int.from_bytes(parameters[0:4], "big")

    salt_bytes = salt.encode("utf-8")
    seed = hashlib.pbkdf2_hmac("sha1", password, salt_bytes, iterations, seed_size)

    return _dk(seed, b"kerberos", seed_size, key_size)


def _dk(key: bytes, constant: bytes, seed_size: int, key_size: int) -> bytes:
    """Key derivation function (RFC 3961 section 2)."""
    plaintext = _nfold(constant, BLOCK_SIZE)

    cipher = AES.new(key, AES.MODE_ECB)

    rndseed = b""
    while len(rndseed) < seed_size:
        ciphertext = cipher.encrypt(plaintext)
        rndseed = rndseed + ciphertext
        plaintext = ciphertext

    return rndseed[:key_size]


def _nfold(input_bytes: bytes, nbytes: int) -> bytes:
    """n-fold (RFC 3961 section 3): concatenates rotations of the input
    and folds them together with ones' complement addition."""
    input_len = len(input_bytes)
    lcm = _lcm(nbytes, input_len)

    bigstr = b"".join(
        _rotate_right(input_bytes, 13 * i) for i in range(lcm // input_len)
    )

    result = bytearray(nbytes)
    for i in range(0, lcm, nbytes):
        result = _add_ones_complement(result, bigstr[i : i + nbytes])

    return bytes(result)


def _rotate_right(data: bytes, nbits: int) -> bytes:
    """Rotates a byte buffer right by nbits bits."""
    length = len(data)
    nbytes = (nbits // 8) % length
    remain = nbits % 8

    result = bytearray(length)
    for i in range(length):
        source_index = (i - nbytes) % length
        prev_index = (source_index - 1) % length
        result[i] = (
            (data[source_index] >> remain)
            | ((data[prev_index] << (8 - remain)) & 0xFF)
        ) & 0xFF

    return bytes(result)


def _add_ones_complement(a: bytearray, b: bytes) -> bytearray:
    """Adds two byte arrays together with ones' complement arithmetic."""
    result = [a[i] + b[i] for i in range(len(a))]

    has_carry = True
    while has_carry:
        has_carry = False
        for i in range(len(result)):
            if result[i] > 0xFF:
                has_carry = True
                next_index = (i + 1) % len(result)
                result[next_index] += result[i] >> 8
                result[i] &= 0xFF

    return bytearray(result)


def _gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def _lcm(a: int, b: int) -> int:
    return a * b // _gcd(a, b)
