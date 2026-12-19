"""业务操作：账号、令牌、业务记录。

main.py 只负责 HTTP 层的顺序（401 → 403 → 422），这里假定入参已经过校验。
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from . import config, security, store
from .errors import (already_initialized, forbidden, invalid_credentials,
                     not_found, not_initialized, unauthenticated, username_taken)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _account(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "username": row["username"],
        "displayName": row["display_name"],
        "role": row["role"],
        "status": row["status"],
    }


def _item(row: sqlite3.Row) -> dict:
    return {"id": row["id"], "value": row["value"]}


# ---------------------------------------------------------------- 状态


def is_initialized() -> bool:
    """契约：空库启动 initialized=false；初始管理员创建成功后为 true。

    标记和账号表应该是同步的，但万一标记被外部清掉而账号还在，
    两者必须给同一个答案（否则 bootstrap 因「有账号」409、ready 却说 false）。
    """
    if store.get_meta("initialized") == "1":
        return True
    with store.read() as conn:
        return _has_any_account(conn)


def ready() -> dict:
    if not store.schema_ok():
        # 结构被破坏（表被删）：契约要求「存储和结构可用时」才 200
        raise sqlite3.OperationalError("结构不完整")
    return {
        "ready": True,
        "contract": config.CONTRACT,
        "project": config.PROJECT,
        "initialized": is_initialized(),
    }


# ---------------------------------------------------------------- 账号


def _has_any_account(conn: sqlite3.Connection) -> bool:
    return conn.execute("SELECT 1 FROM accounts LIMIT 1").fetchone() is not None


def bootstrap(username: str, password: str) -> dict:
    """创建首个业务管理员。显示名按约定固定。"""
    if store.get_meta("initialized") == "1":
        raise already_initialized()
    with store.read() as conn:
        if _has_any_account(conn):
            # 契约：数据区已有账号时也拒绝（哪怕 initialized 标记没置）
            raise already_initialized()
    # pbkdf2 要 80ms 上下，放在事务外面算：否则整把 DB 锁会被占住
    salt = security.new_salt()
    password_hash = security.hash_password(password, salt)
    with store.tx() as conn:
        if store.get_meta("initialized") == "1" or _has_any_account(conn):
            raise already_initialized()
        account_id = store.next_id(conn, "accounts", "u")
        conn.execute(
            "INSERT INTO accounts (id, username, password_hash, salt, display_name,"
            " role, status, is_bootstrap, created_at) VALUES (?, ?, ?, ?, ?, ?, 'active', 1, ?)",
            (account_id, username, password_hash, salt,
             config.BOOTSTRAP_DISPLAY_NAME, config.ADMIN_ROLE, _now()))
        store.set_meta("initialized", "1")
        row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
        return _account(row)


def register(username: str, password: str, display_name: str | None) -> dict:
    if not is_initialized():
        raise not_initialized()
    salt = security.new_salt()
    password_hash = security.hash_password(password, salt)   # 在事务外算，别占着锁
    try:
        with store.tx() as conn:
            account_id = store.next_id(conn, "accounts", "u")
            conn.execute(
                "INSERT INTO accounts (id, username, password_hash, salt, display_name,"
                " role, status, is_bootstrap, created_at) VALUES (?, ?, ?, ?, ?, ?, 'active', 0, ?)",
                (account_id, username, password_hash, salt,
                 display_name if display_name is not None else username,
                 config.DEFAULT_ROLE, _now()))
            row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    except sqlite3.IntegrityError:
        raise username_taken()
    return _account(row)


# 账号不存在时也走一遍同强度的哈希，避免用响应时间差枚举用户名
_DUMMY_SALT = "00" * 16
_DUMMY_HASH = "00" * 64


def login(username: str, password: str) -> dict:
    with store.read() as conn:
        row = conn.execute("SELECT * FROM accounts WHERE username = ?", (username,)).fetchone()
    if row is None or row["status"] != "active":
        # 无论哪种情况都算一次 pbkdf2，耗时与真实校验一致，不泄露账号是否存在
        security.verify_password(password, _DUMMY_SALT, _DUMMY_HASH)
        raise invalid_credentials()
    if not security.verify_password(password, row["salt"], row["password_hash"]):
        raise invalid_credentials()
    token = security.new_token()
    with store.tx() as conn:
        # 复查：verify_password 要 80ms，期间账号可能被停用/改角色并撤销了令牌；
        # 在同一个事务里再确认一次状态，避免给已停用的账号签发新令牌
        fresh = conn.execute("SELECT * FROM accounts WHERE id = ?", (row["id"],)).fetchone()
        if fresh is None or fresh["status"] != "active":
            raise invalid_credentials()
        conn.execute("INSERT INTO tokens (token, account_id, created_at) VALUES (?, ?, ?)",
                     (token, row["id"], _now()))
    return {"accessToken": token, "tokenType": "Bearer", "user": _account(fresh)}


def authenticate(token: str) -> sqlite3.Row:
    with store.read() as conn:
        row = conn.execute(
            "SELECT a.*, t.token AS tok FROM tokens t JOIN accounts a ON a.id = t.account_id"
            " WHERE t.token = ? AND t.revoked = 0", (token,)).fetchone()
    if row is None:
        raise unauthenticated()
    if row["status"] != "active":
        raise unauthenticated()
    return row


def logout(token: str) -> None:
    # 检查 + 撤销放进同一个事务：两个并发的 logout 只有一个能成功，
    # 另一个看到 revoked=1 就按「已登出的令牌」返回 401
    with store.tx() as conn:
        row = conn.execute(
            "SELECT t.revoked AS revoked, a.status AS status FROM tokens t"
            " JOIN accounts a ON a.id = t.account_id WHERE t.token = ?",
            (token,)).fetchone()
        if row is None or row["revoked"] or row["status"] != "active":
            raise unauthenticated()
        conn.execute("UPDATE tokens SET revoked = 1 WHERE token = ?", (token,))


def list_accounts() -> dict:
    with store.read() as conn:
        rows = conn.execute("SELECT * FROM accounts ORDER BY id ASC").fetchall()
    return {"items": [_account(r) for r in rows]}


def update_access(caller: sqlite3.Row, target_id: str, role: str, status: str) -> dict:
    if target_id == caller["id"]:
        raise forbidden("不能修改自己的角色或状态")
    # 查目标、判身份、比新旧值、写、撤令牌——全在同一个事务里，避免 TOCTOU
    with store.tx() as conn:
        target = conn.execute("SELECT * FROM accounts WHERE id = ?", (target_id,)).fetchone()
        if target is None:
            raise not_found("账号不存在")
        if target["is_bootstrap"]:
            raise forbidden("不能修改初始业务管理员")
        if caller["is_bootstrap"] and target_id == caller["id"]:
            raise forbidden("不能修改初始业务管理员")
        changed = target["role"] != role or target["status"] != status
        conn.execute("UPDATE accounts SET role = ?, status = ? WHERE id = ?",
                     (role, status, target_id))
        if changed:
            conn.execute("UPDATE tokens SET revoked = 1 WHERE account_id = ?", (target_id,))
        row = conn.execute("SELECT * FROM accounts WHERE id = ?", (target_id,)).fetchone()
    return _account(row)


# ---------------------------------------------------------------- 记录


def create_item(value: int) -> dict:
    with store.tx() as conn:
        item_id = store.next_id(conn, "items", "I")
        conn.execute("INSERT INTO items (id, value, created_at) VALUES (?, ?, ?)",
                     (item_id, value, _now()))
    return {"id": item_id}


def get_item(item_id: str) -> dict:
    with store.read() as conn:
        row = conn.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
    if row is None:
        raise not_found("记录不存在")
    return _item(row)


def list_items() -> dict:
    with store.read() as conn:
        rows = conn.execute("SELECT * FROM items ORDER BY id ASC").fetchall()
    return {"items": [_item(r) for r in rows]}


def patch_item(item_id: str, value: int) -> dict:
    with store.tx() as conn:
        cur = conn.execute("UPDATE items SET value = ? WHERE id = ?", (value, item_id))
        if cur.rowcount == 0:
            raise not_found("记录不存在")
        row = conn.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
    return _item(row)


def delete_item(item_id: str) -> None:
    with store.tx() as conn:
        cur = conn.execute("DELETE FROM items WHERE id = ?", (item_id,))
        if cur.rowcount == 0:
            raise not_found("记录不存在")
