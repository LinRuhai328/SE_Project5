"""SQLite 存储：账号、令牌、业务记录、初始化标记。"""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS accounts (
    id            TEXT PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    salt          TEXT NOT NULL,
    display_name  TEXT NOT NULL,
    role          TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'active',
    is_bootstrap  INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
    token      TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS items (
    id         TEXT PRIMARY KEY,
    value      INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
"""

_lock = threading.RLock()
_conn: sqlite3.Connection | None = None


def _connect() -> sqlite3.Connection:
    try:
        config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        # DATA_DIR 被占成一个普通文件、或目录不可建：这不是 sqlite3.Error，
        # 统一转成 sqlite3.OperationalError，走 503 NOT_READY 而不是 500
        raise sqlite3.OperationalError("数据目录不可用") from exc
    conn = sqlite3.connect(str(config.DB_PATH), check_same_thread=False,
                           isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init() -> None:
    """建表。空库时只建结构，账号要等 bootstrap 才有。"""
    global _conn
    with _lock:
        if _conn is None:
            _conn = _connect()
        _conn.executescript(SCHEMA)


def connection() -> sqlite3.Connection:
    if _conn is None:
        init()
    return _conn


@contextmanager
def read():
    """读操作：共享连接必须串行使用，否则一个线程的事务会打断另一个线程的查询。"""
    with _lock:
        yield connection()


@contextmanager
def tx():
    """写事务：出错回滚。COMMIT 失败也要回滚，否则连接会卡在事务里。"""
    conn = connection()
    with _lock:
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            conn.execute("COMMIT")
        except Exception:
            # 包括 COMMIT 自身失败（磁盘满、I/O 错）：必须 ROLLBACK，
            # 否则这条共享连接停在事务里，之后每个 tx() 都会
            # "cannot start a transaction within a transaction"
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise


def get_meta(key: str) -> str | None:
    with _lock:
        row = connection().execute(
            "SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else None


_EXPECTED_COLUMNS = {
    "meta": {"key", "value"},
    "accounts": {"id", "username", "password_hash", "salt", "display_name",
                 "role", "status", "is_bootstrap", "created_at"},
    "tokens": {"token", "account_id", "created_at", "revoked"},
    "items": {"id", "value", "created_at"},
}


def schema_ok() -> bool:
    """结构和必需的列都在才算可用（契约：存储和结构可用时 /v1/ready 才 200）。"""
    with _lock:
        conn = connection()
        for table, columns in _EXPECTED_COLUMNS.items():
            rows = conn.execute("PRAGMA table_info({})".format(table)).fetchall()
            if not rows and columns:
                return False
            if not columns <= {row["name"] for row in rows}:
                return False
    return True


def set_meta(key: str, value: str) -> None:
    with _lock:
        connection().execute(
            "INSERT INTO meta (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value))


def next_id(conn: sqlite3.Connection, table: str, prefix: str) -> str:
    """用 meta 里的计数器生成 ID，避免并发下 max(id) 冲突。"""
    key = "seq_" + table
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    n = 1
    if row:
        try:
            n = int(row["value"]) + 1
        except (TypeError, ValueError):
            # 计数器被写成了非数字：按「丢了」处理，从 1 开始并跳过已占用编号
            n = 1
    # 计数器丢了（meta 被删）或落后时，跳过已经被占用的编号：
    # 否则 INSERT 会撞主键，连账号都建不出来
    while conn.execute(
            "SELECT 1 FROM {} WHERE id = ?".format(table),
            ("{}{}".format(prefix, n),)).fetchone() is not None:
        n += 1
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, str(n)))
    return "{}{}".format(prefix, n)
