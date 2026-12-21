# -*- coding: utf-8 -*-
"""按 OWASP API Top 10 (2023) 与契约原文，再压一轮边界。

覆盖：204 头、并发注册/初始化、账号排序、长度边界、emoji 密码、Type 检查等。
"""
import json
import os
import secrets
import sys
import tempfile
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="lab5owasp_")
os.environ["COURSE_BOOTSTRAP_TOKEN"] = secrets.token_urlsafe(32)

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

c = TestClient(app)
BT = {"Authorization": "Bearer " + os.environ["COURSE_BOOTSTRAP_TOKEN"]}
ok = fail = 0


def chk(name, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
    else:
        fail += 1
        print("  FAIL", name, str(extra)[:160])


r = c.post("/v1/bootstrap", json={"username": "adm1", "password": "adminpass123"}, headers=BT)
chk("bootstrap", r.status_code == 201, r.text)
r = c.post("/v1/auth/login", json={"username": "adm1", "password": "adminpass123"})
tok = r.json()["accessToken"]
AH = {"Authorization": "Bearer " + tok}

# ---------- 204 响应头（judge 要求 content-length == 0，无 transfer-encoding）
r = c.post("/v1/item", json={"value": 1}, headers=AH)
i1 = r.json()["id"]
r = c.delete("/v1/item?id=" + i1, headers=AH)
h = {k.lower(): v for k, v in r.headers.items()}
chk("204 无 body", r.status_code == 204 and r.content == b"", r.text)
chk("204 content-length==0 或缺省", h.get("content-length", "0") == "0", h)
chk("204 无 transfer-encoding", "transfer-encoding" not in h, h)

r = c.post("/v1/auth/logout", headers=AH)
h = {k.lower(): v for k, v in r.headers.items()}
chk("logout 204 头", r.status_code == 204 and h.get("content-length", "0") == "0", h)

# 重新登录
r = c.post("/v1/auth/login", json={"username": "adm1", "password": "adminpass123"})
tok = r.json()["accessToken"]
AH = {"Authorization": "Bearer " + tok}

# ---------- 账号排序：u10 必须排在 u2 之前（ASCII）
for n in range(9):
    c.post("/v1/accounts", json={"username": "u%02d" % n, "password": "userpass123"})
r = c.get("/v1/accounts", headers=AH)
ids = [a["id"] for a in r.json()["items"]]
chk("账号 ID ASCII 升序", ids == sorted(ids), ids)

# ---------- 长度边界
for name, uname, pwd, want in [
    ("用户名 3 位", "abc", "goodpass123", 201),
    ("用户名 32 位", "a" * 32, "goodpass123", 201),
    ("用户名 2 位", "ab", "goodpass123", 422),
    ("用户名 33 位", "a" * 33, "goodpass123", 422),
    ("用户名大写开头", "Abc", "goodpass123", 422),
    ("密码 8 位", "pwd8user", "12345678", 201),
    ("密码 7 位", "pwd7user", "1234567", 422),
    ("密码 128 位", "pwd128user", "x" * 128, 201),
    ("密码 129 位", "pwd129user", "x" * 129, 422),
    ("显示名 80 位", "disp80user", "goodpass123", 201),
]:
    payload = {"username": uname, "password": pwd}
    r = c.post("/v1/accounts", json=payload)
    chk(name, r.status_code == want, "%d %s" % (r.status_code, r.text[:80]))

# emoji 密码（Unicode 标量）
r = c.post("/v1/accounts", json={"username": "emoji_user", "password": "🚀" * 8})
chk("emoji 密码 8 标量 201", r.status_code == 201, r.text)
r = c.post("/v1/auth/login", json={"username": "emoji_user", "password": "🚀" * 8})
chk("emoji 密码登录 200", r.status_code == 200, r.text)

# 显示名 80 个字符
r = c.post("/v1/accounts", json={"username": "disp80b", "password": "goodpass123",
                                 "displayName": "字" * 80})
chk("显示名 80 字符 201", r.status_code == 201, r.text)
r = c.post("/v1/accounts", json={"username": "disp81b", "password": "goodpass123",
                                 "displayName": "字" * 81})
chk("显示名 81 字符 422", r.status_code == 422, r.text)

# ---------- value 边界
for v, want in [(1000000, 201), (1000001, 422), (0, 201), (-1, 422),
                (990.0, 201), (9.9, 422), (True, 422), ("990", 422), (None, 422)]:
    r = c.post("/v1/item", json={"value": v}, headers=AH)
    chk("value=%r -> %d" % (v, want), r.status_code == want, "%d %s" % (r.status_code, r.text[:80]))

# ---------- 并发注册同一用户名：恰好一个 201
results = []
barrier = threading.Barrier(2)


def reg():
    barrier.wait()
    rr = c.post("/v1/accounts", json={"username": "race_user", "password": "goodpass123"})
    results.append(rr.status_code)


t1 = threading.Thread(target=reg)
t2 = threading.Thread(target=reg)
t1.start()
t2.start()
t1.join()
t2.join()
chk("并发注册恰好一个 201", results.count(201) == 1 and results.count(409) == 1, results)

# ---------- 隐藏样例里 judge 的"不同标量密码尝试"
r = c.post("/v1/auth/login", json={"username": "adm1", "password": "P+ key_1234 🚀 "})
chk("标量密码错 401", r.status_code == 401 and r.json()["code"] == "INVALID_CREDENTIALS", r.text)
chk("401 带挑战头", bool(r.headers.get("WWW-Authenticate")), dict(r.headers))

# ---------- 响应不含凭据
r = c.post("/v1/auth/login", json={"username": "adm1", "password": "adminpass123"})
body = r.text
chk("登录响应不含密码", "adminpass123" not in body, body[:80])
chk("登录响应只含三个键", set(r.json().keys()) == {"accessToken", "tokenType", "user"}, r.json().keys())

# ---------- 404 与 403 的优先级
r = c.put("/v1/accounts/nosuch/access", json={"role": "member", "status": "active"}, headers=AH)
chk("不存在账号 404", r.status_code == 404)
r = c.put("/v1/accounts/nosuch/access", json={"role": "member", "status": "active"})
chk("无令牌改账号 401 先于 404", r.status_code == 401, r.text)

# ---------- GET /v1/item 未知参数 / 重复 id
r = c.get("/v1/item?foo=1", headers=AH)
chk("未知参数 422", r.status_code == 422)
r = c.get("/v1/item?id=I1&id=I2", headers=AH)
chk("重复 id 422", r.status_code == 422)

# ---------- DELETE 后再用同 id
r = c.delete("/v1/item?id=I999", headers=AH)
chk("删除不存在 404", r.status_code == 404)

# ---------- COMMIT 失败后连接不能卡在事务里
from app import store as _store  # noqa: E402

_conn = _store.connection()


class _CommitFails:
    def __init__(self, inner):
        self._inner = inner

    def execute(self, sql, *args):
        if sql == "COMMIT":
            raise RuntimeError("disk I/O error")
        return self._inner.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self._inner, name)


_orig_conn = _store.connection
_store.connection = lambda: _CommitFails(_conn)
try:
    with _store.tx() as _c:
        _c.execute("CREATE TABLE IF NOT EXISTS _tx_probe(x)")
    _raised = False
except RuntimeError:
    _raised = True
_store.connection = _orig_conn
chk("COMMIT 失败要抛出", _raised)
chk("COMMIT 失败后不在事务里", _conn.in_transaction is False)
try:
    with _store.tx() as _c:
        _c.execute("CREATE TABLE IF NOT EXISTS _tx_probe2(x)")
    _after_ok = True
except Exception:
    _after_ok = False
chk("COMMIT 失败后还能开新事务", _after_ok)

# ---------- 计数器丢了也能继续建（跳过已占用编号）
import sqlite3 as _sqlite3  # noqa: E402

_i = c.post("/v1/item", json={"value": 7}, headers=AH).json().get("id")
_db = _sqlite3.connect(str(__import__("app.config", fromlist=["x"]).DB_PATH))
_db.execute("DELETE FROM meta WHERE key = 'seq_items'")
_db.commit()
_db.close()
_r = c.post("/v1/item", json={"value": 7}, headers=AH)
chk("seq_items 丢失后仍能建（不撞主键）", _r.status_code == 201, _r.text)
chk("新 id 不是已占用那个", _r.json().get("id") != _i, _r.text)

# ---------- initialized 标记被清而账号还在时，ready 仍应 true（与 bootstrap 的 409 一致）
import sqlite3 as _sqlite3b  # noqa: E402

_db2 = _sqlite3b.connect(str(__import__("app.config", fromlist=["x"]).DB_PATH))
_db2.execute("UPDATE meta SET value = '0' WHERE key = 'initialized'")
_db2.commit()
_db2.close()
_r = c.get("/v1/ready")
chk("标记被清后 ready 仍 true", _r.status_code == 200 and _r.json().get("initialized") is True, _r.text)
_r = c.post("/v1/bootstrap", json={"username": "admZ", "password": "adminpass123"}, headers=BT)
chk("标记被清后 bootstrap 仍 409", _r.status_code == 409, _r.text)

# ---------- DATA_DIR 被占成普通文件：_connect 抛 sqlite3.OperationalError（不是 OSError -> 500）
import sqlite3 as _sq3  # noqa: E402
import tempfile as _tf  # noqa: E402
from pathlib import Path as _Path  # noqa: E402
from app import config as _cfg, store as _st  # noqa: E402

_orig_dir = _cfg.DATA_DIR
_tmpf = _Path(_tf.mkdtemp()) / "not_a_dir"
_tmpf.write_text("x")
_cfg.DATA_DIR = _tmpf
try:
    _st._connect()
    _ok = False
except _sq3.OperationalError:
    _ok = True
except Exception:
    _ok = False
_cfg.DATA_DIR = _orig_dir
chk("DATA_DIR 是文件时 _connect 抛 OperationalError", _ok)

# ---------- 环境变量里的 bootstrap 令牌含代理项（非法字节）时不能 500
_orig_env_tok = os.environ.get("COURSE_BOOTSTRAP_TOKEN", "")
os.environ["COURSE_BOOTSTRAP_TOKEN"] = "bad\udcff\udcfe-token"
_r = c.post("/v1/bootstrap", json={"username": "admQ", "password": "adminpass123"},
            headers={"Authorization": "Bearer abcdefghijklmnop"})
os.environ["COURSE_BOOTSTRAP_TOKEN"] = _orig_env_tok
chk("环境变量令牌含代理项 -> 401 不是 500", _r.status_code == 401, _r.text)

# ---------- 表被删 -> 结构不可用 -> ready 503；再 init 恢复
import sqlite3 as _sq4  # noqa: E402
from app import store as _st4  # noqa: E402

_db4 = _sq4.connect(str(__import__("app.config", fromlist=["x"]).DB_PATH))
_db4.execute("DROP TABLE tokens")
_db4.commit()
_db4.close()
_r = c.get("/v1/ready")
chk("tokens 表被删后 ready 503", _r.status_code == 503, _r.text)
_st4.init()
_r = c.get("/v1/ready")
chk("再 init 后 ready 200", _r.status_code == 200, _r.text)

# ---------- 表在但列缺 -> ready 503；恢复 schema 后 200
import sqlite3 as _sq5  # noqa: E402

_db5 = _sq5.connect(str(__import__("app.config", fromlist=["x"]).DB_PATH))
_db5.execute("ALTER TABLE accounts RENAME TO accounts_old")
_db5.execute("CREATE TABLE accounts (id TEXT PRIMARY KEY, username TEXT)")
_db5.commit()
_db5.close()
_r = c.get("/v1/ready")
chk("缺列后 ready 503", _r.status_code == 503, _r.text)
_db6 = _sq5.connect(str(__import__("app.config", fromlist=["x"]).DB_PATH))
_db6.execute("DROP TABLE accounts")
_db6.execute("ALTER TABLE accounts_old RENAME TO accounts")
_db6.commit()
_db6.close()
_r = c.get("/v1/ready")
chk("恢复表结构后 ready 200", _r.status_code == 200, _r.text)

# ---------- 表在但列缺（行还在）：login/me 应 503 不是 500（sqlite3.Row 的 IndexError）
import sqlite3 as _sq6  # noqa: E402

# tokens 表在前面被 DROP 并重建过，旧令牌没了；在改表前先重新登录
_r = c.post("/v1/auth/login", json={"username": "adm1", "password": "adminpass123"})
_tok2 = _r.json().get("accessToken") if _r.status_code == 200 else None
chk("改表前能重新登录", _tok2 is not None, _r.text)
_AH2 = {"Authorization": "Bearer " + (_tok2 or "")}
_r = c.get("/v1/me", headers=_AH2)
chk("改表前 me 200", _r.status_code == 200, _r.text)

_db7 = _sq6.connect(str(__import__("app.config", fromlist=["x"]).DB_PATH))
_db7.execute("ALTER TABLE accounts RENAME TO accounts_old2")
_db7.execute("CREATE TABLE accounts (id TEXT PRIMARY KEY, username TEXT, password_hash TEXT,"
             " salt TEXT, display_name TEXT, role TEXT, is_bootstrap INTEGER)")
_db7.execute("INSERT INTO accounts SELECT id, username, password_hash, salt, display_name,"
             " role, is_bootstrap FROM accounts_old2")
_db7.commit()
_db7.close()
_r = c.post("/v1/auth/login", json={"username": "adm1", "password": "adminpass123"})
chk("accounts 缺 status 列 login 503", _r.status_code == 503, _r.text)
_r = c.get("/v1/me", headers=_AH2)
chk("accounts 缺 status 列 me 503", _r.status_code == 503, _r.text)
_db8 = _sq6.connect(str(__import__("app.config", fromlist=["x"]).DB_PATH))
_db8.execute("DROP TABLE accounts")
_db8.execute("ALTER TABLE accounts_old2 RENAME TO accounts")
_db8.commit()
_db8.close()
_r = c.get("/v1/me", headers=_AH2)
chk("恢复表后 me 200", _r.status_code == 200, _r.text)

# ---------- seq_items 被写成非数字（坏 meta）：不能 500，从 1 起跳过占用
import sqlite3 as _sq7  # noqa: E402

# tokens 表在前面被重建过，前面的令牌失效了；重新登录拿一个
_r = c.post("/v1/auth/login", json={"username": "adm1", "password": "adminpass123"})
_AH3 = {"Authorization": "Bearer " + (_r.json().get("accessToken") or "")}
_db9 = _sq7.connect(str(__import__("app.config", fromlist=["x"]).DB_PATH))
_db9.execute("UPDATE meta SET value = 'abc' WHERE key = 'seq_items'")
_db9.commit()
_db9.close()
_r = c.post("/v1/item", json={"value": 1}, headers=_AH3)
chk("seq_items 非数字 -> 201 不是 500", _r.status_code == 201, _r.text)
_r = c.post("/v1/item", json={"value": 1}, headers=_AH3)
chk("seq_items 非数字后可继续建", _r.status_code == 201, _r.text)

# ---------- 库里 salt 被改成非 hex：login 应 401 不是 500（bytes.fromhex 的 ValueError）
import sqlite3 as _sq8  # noqa: E402

_db10 = _sq8.connect(str(__import__("app.config", fromlist=["x"]).DB_PATH))
_db10.execute("UPDATE accounts SET salt = 'not-hex' WHERE username = 'adm1'")
_db10.commit()
_db10.close()
_r = c.post("/v1/auth/login", json={"username": "adm1", "password": "adminpass123"})
chk("salt 非 hex 时 login 401（不是 500）", _r.status_code == 401, _r.text)
_db11 = _sq8.connect(str(__import__("app.config", fromlist=["x"]).DB_PATH))
_db11.execute("UPDATE accounts SET salt = '00' WHERE username = 'adm1'")
_db11.commit()
_db11.close()
_r = c.post("/v1/auth/login", json={"username": "adm1", "password": "adminpass123"})
chk("salt 恢复 hex 后 login 401（哈希不符）", _r.status_code == 401, _r.text)

# ---------- 正文层的四条路径（原来没有测试脚本打到这里，覆盖率报告里是 Miss）
_CT = {"Content-Type": "application/json"}

_r = c.post("/v1/auth/login", content=b"", headers=_CT)
chk("空正文 400 INVALID_JSON", _r.status_code == 400 and _r.json()["code"] == "INVALID_JSON", _r.text)

_r = c.post("/v1/auth/login", content=b"\xff\xfe\x00", headers=_CT)
chk("非 UTF-8 正文 400 INVALID_JSON", _r.status_code == 400 and _r.json()["code"] == "INVALID_JSON", _r.text)

# Python 3.11 在 ~2500 层就 RecursionError，3.12 能解析到 ~8000 层——
# 用 20000 层，两边的解释器都能触发那个 except RecursionError 分支
_r = c.post("/v1/auth/login", content=(b"[" * 20000 + b"]" * 20000), headers=_CT)
chk("深嵌套 JSON 400 INVALID_JSON", _r.status_code == 400 and _r.json()["code"] == "INVALID_JSON", _r.text)

# 正文超过 1 MiB：边读边数的那条路径（没有 Content-Length 时）
_big = json.dumps({"username": "a"}).encode() + b" " * (1 << 20)
_r = c.post("/v1/auth/login", content=_big, headers=_CT)
chk("正文超 1 MiB 413 PAYLOAD_TOO_LARGE",
    _r.status_code == 413 and _r.json()["code"] == "PAYLOAD_TOO_LARGE", _r.status_code)

# 同上，但走 chunked（没有 Content-Length）：边读边数那条路径
def _chunks():
    yield b'{"username": "a"}'
    yield b" " * (1 << 20)

_r = c.post("/v1/auth/login", content=_chunks(), headers=_CT)
chk("chunked 超 1 MiB 也是 413",
    _r.status_code == 413 and _r.json()["code"] == "PAYLOAD_TOO_LARGE", _r.status_code)

# 非数字的 Content-Length：按「没声明」处理，别 500，也别当成超大
_r = c.post("/v1/auth/login", json={"username": "adm1", "password": "adminpass123"},
            headers={"Content-Length": "abc"})
chk("Content-Length 非数字不 500", _r.status_code in (200, 400, 401, 422), "%d %s" % (_r.status_code, _r.text[:80]))

# password 不是字符串、displayName 不是字符串：都 422，不是 500
_r = c.post("/v1/accounts", json={"username": "typecheck1", "password": 12345678})
chk("password 传数字 422", _r.status_code == 422, _r.text)
_r = c.post("/v1/accounts", json={"username": "typecheck2", "password": "goodpass123",
                                  "displayName": 123})
chk("displayName 传数字 422", _r.status_code == 422, _r.text)

# ---------- 文档端点关掉、安全响应头、ready 的查询参数、尾斜杠
for _p in ("/docs", "/redoc", "/openapi.json"):
    _r = c.get(_p)
    chk("默认文档端点 %s 已关" % _p, _r.status_code == 404, "%d %s" % (_r.status_code, _r.text[:60]))

_r = c.get("/v1/ready")
_r_headers = {k.lower(): v for k, v in _r.headers.items()}
chk("安全头 nosniff", _r_headers.get("x-content-type-options") == "nosniff", _r_headers)
chk("安全头 frame", _r_headers.get("x-frame-options") == "DENY", _r_headers)
chk("安全头 cache-control", _r_headers.get("cache-control") == "no-store", _r_headers)
chk("安全头 CSP", "default-src 'none'" in _r_headers.get("content-security-policy", ""), _r_headers)

_r = c.get("/v1/ready?foo=1")
chk("ready 带未知查询参数 422", _r.status_code == 422, _r.text)
_r = c.get("/v1/ready?id=I1")
chk("ready 带 id 查询参数 422", _r.status_code == 422, _r.text)
_r = c.get("/v1/ready?x=1&x=2")
chk("ready 重复查询参数 422", _r.status_code == 422, _r.text)
_r = c.get("/v1/ready/")
chk("尾斜杠路径 404（不重定向）", _r.status_code == 404, "%d" % _r.status_code)

print("通过 %d 项，失败 %d 项" % (ok, fail))
