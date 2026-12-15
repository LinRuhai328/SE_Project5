"""密码与令牌。

密码用 pbkdf2_hmac + 随机盐，只存哈希；令牌是随机串，落库以便登出时撤销。
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

ITERATIONS = 120_000


def new_salt() -> str:
    return secrets.token_hex(16)


def hash_password(password: str, salt: str) -> str:
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), ITERATIONS)
    return digest.hex()


def verify_password(password: str, salt: str, expected: str) -> bool:
    return hmac.compare_digest(hash_password(password, salt), expected)


def new_token() -> str:
    return secrets.token_urlsafe(32)
