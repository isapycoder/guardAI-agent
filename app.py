"""Autenticação com hashes de senha derivados por scrypt e SQLite."""

import hashlib
import hmac
import secrets
import sqlite3


_SCRYPT_N = 1 << 17
_SCRYPT_R = 8
_SCRYPT_P = 1
_LEGACY_SCRYPT_N = 1 << 14
_SALT_BYTES = 16
_HASH_BYTES = 32
_MAX_USERNAME_BYTES = 255
_MAX_PASSWORD_BYTES = 1024
# O custo atual precisa de cerca de 128 MiB. Definimos um limite explícito
# maior que isso para não depender do limite padrão do OpenSSL.
_SCRYPT_MAXMEM = 256 * 1024 * 1024
_SUPPORTED_SCRYPT_PARAMS = {
    (_SCRYPT_N, _SCRYPT_R, _SCRYPT_P),
    (_LEGACY_SCRYPT_N, _SCRYPT_R, _SCRYPT_P),
}
# Hash fictício: para usuários inexistentes ou registros inválidos, a verificação
# ainda executa scrypt e reduz a diferença de tempo que revela nomes cadastrados.
_DUMMY_HASH = (
    f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}$"
    f"{'00' * _SALT_BYTES}${'00' * _HASH_BYTES}"
)


def _password_bytes(password: str) -> bytes | None:
    if not isinstance(password, str):
        return None
    try:
        encoded = password.encode("utf-8")
    except UnicodeEncodeError:
        return None
    if not encoded or len(encoded) > _MAX_PASSWORD_BYTES:
        return None
    return encoded


def _parse_hash(stored_hash: str) -> tuple[int, int, int, bytes, bytes] | None:
    if not isinstance(stored_hash, str) or len(stored_hash) > 128:
        return None

    try:
        algorithm, n_text, r_text, p_text, salt_hex, digest_hex = stored_hash.split("$")
        n, r, p = int(n_text), int(r_text), int(p_text)
        if (
            algorithm != "scrypt"
            or (n, r, p) not in _SUPPORTED_SCRYPT_PARAMS
            or len(salt_hex) != _SALT_BYTES * 2
            or len(digest_hex) != _HASH_BYTES * 2
        ):
            return None
        salt = bytes.fromhex(salt_hex)
        digest = bytes.fromhex(digest_hex)
    except (ValueError, TypeError):
        return None

    if len(salt) != _SALT_BYTES or len(digest) != _HASH_BYTES:
        return None
    return n, r, p, salt, digest


def _derive(password_bytes: bytes, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        password_bytes,
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=_HASH_BYTES,
        maxmem=_SCRYPT_MAXMEM,
    )


def hash_password(password: str) -> str:
    """Gera um hash scrypt versionado para armazenar em users.password_hash."""
    password_bytes = _password_bytes(password)
    if password_bytes is None:
        raise ValueError("A senha está vazia, inválida ou excede o tamanho permitido.")

    salt = secrets.token_bytes(_SALT_BYTES)
    digest = _derive(password_bytes, salt, _SCRYPT_N, _SCRYPT_R, _SCRYPT_P)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${digest.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    password_bytes = _password_bytes(password)
    if password_bytes is None:
        return False

    parsed = _parse_hash(stored_hash)
    valid_record = parsed is not None
    if parsed is None:
        # Hash fictício válido em formato e custo: evita retorno rápido por
        # hash ausente ou malformado, que também poderia revelar a existência da conta.
        parsed = _parse_hash(_DUMMY_HASH)
        assert parsed is not None

    n, r, p, salt, expected_digest = parsed
    actual_digest = _derive(password_bytes, salt, n, r, p)
    matches = hmac.compare_digest(actual_digest, expected_digest)
    return valid_record and matches


def login(conn: sqlite3.Connection, username: str, password: str) -> bool:
    """Autentica sem revelar qual campo falhou e atualiza hashes legados após sucesso.

    O endpoint que chama esta função também deve aplicar limitação de tentativas
    por conta e por origem; esta camada não recebe endereço IP nem contexto HTTP.
    """
    if not isinstance(username, str):
        return False
    try:
        username_bytes = username.encode("utf-8")
    except UnicodeEncodeError:
        return False
    if not username_bytes or len(username_bytes) > _MAX_USERNAME_BYTES:
        return False
    password_bytes = _password_bytes(password)
    if password_bytes is None:
        return False

    row = conn.execute(
        "SELECT password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    stored_hash = row[0] if row is not None else _DUMMY_HASH
    parsed = _parse_hash(stored_hash)
    verified = _verify_password(password, stored_hash)

    # Equaliza o trabalho dos hashes atuais e legados em tentativas inválidas.
    # Assim, um hash legado não fica mais barato de distinguir por tempo.
    current_params = (_SCRYPT_N, _SCRYPT_R, _SCRYPT_P)
    checked_params = parsed[:3] if parsed is not None else current_params
    balance_params = (
        (_LEGACY_SCRYPT_N, _SCRYPT_R, _SCRYPT_P)
        if checked_params == current_params
        else current_params
    )
    _derive(password_bytes, bytes(_SALT_BYTES), *balance_params)

    if row is None or parsed is None or not verified:
        return False

    if parsed[:3] != (_SCRYPT_N, _SCRYPT_R, _SCRYPT_P):
        upgraded_hash = hash_password(password)
        conn.execute(
            "UPDATE users SET password_hash = ? "
            "WHERE username = ? AND password_hash = ?",
            (upgraded_hash, username, stored_hash),
        )
    return True
