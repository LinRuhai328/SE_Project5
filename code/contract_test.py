# -*- coding: utf-8 -*-
"""隐藏样例可能覆盖的错误分支，逐条对契约核对。

在 TestClient 上跑，不改动 selftest.py（那份是给报告看的主自测）。
"""
import os
import secrets
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="lab5edge_")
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


def h(tok):
    return {"Authorization": "Bearer " + tok, "Content-Type": "application/json"}


# ---------- 未初始化阶段
r = c.get("/v1/ready")
chk("空库 ready", r.status_code == 200 and r.json()["initialized"] is False, r.text)

r = c.post("/v1/accounts", json={"username": "early1", "password": "earlypass123"})
chk("未初始化注册 409 NOT_INITIALIZED", r.status_code == 409 and r.json()["code"] == "NOT_INITIALIZED", r.text)

r = c.get("/v1/me")
chk("无令牌 me 401+Bearer", r.status_code == 401 and r.headers.get("WWW-Authenticate") == "Bearer", r.text)

r = c.post("/v1/bootstrap", json={"username": "admin1", "password": "adminpass123"})
chk("bootstrap 无令牌 401", r.status_code == 401 and r.headers.get("WWW-Authenticate") == "Bearer", r.text)

r = c.post("/v1/bootstrap", json={"username": "admin1", "password": "adminpass123"},
           headers={"Authorization": "Bearer " + "x" * 30})
chk("bootstrap 错令牌 401", r.status_code == 401, r.text)

# 令牌对但正文坏 → 400（先验令牌、再解析正文）
r = c.post("/v1/bootstrap", content=b"{bad", headers={**BT, "Content-Type": "application/json"})
chk("bootstrap 坏正文 400", r.status_code == 400 and r.json()["code"] == "INVALID_JSON", r.text)

# 401 优先于 400：错令牌 + 坏正文
r = c.post("/v1/bootstrap", content=b"{bad",
           headers={"Authorization": "Bearer nope", "Content-Type": "application/json"})
chk("bootstrap 错令牌+坏正文 401", r.status_code == 401, r.text)

# 令牌对但内容类型错 → 415
r = c.post("/v1/bootstrap", content=b'{"username":"a","password":"b"*10}',
           headers={"Authorization": BT["Authorization"], "Content-Type": "text/plain"})
chk("bootstrap 415", r.status_code == 415, r.text)

# 未知字段 422
r = c.post("/v1/bootstrap", json={"username": "admin1", "password": "adminpass123", "displayName": "x"},
           headers=BT)
chk("bootstrap 未知字段 422", r.status_code == 422, r.text)

# 用户名不合规 422
r = c.post("/v1/bootstrap", json={"username": "Admin1", "password": "adminpass123"}, headers=BT)
chk("bootstrap 大写用户名 422", r.status_code == 422, r.text)

# 成功
r = c.post("/v1/bootstrap", json={"username": "admin1", "password": "adminpass123"}, headers=BT)
chk("bootstrap 201", r.status_code == 201 and r.json()["role"] == "admin"
    and r.json()["displayName"] == "课程业务管理员", r.text)
admin_id = r.json()["id"]

# 重复 bootstrap 409
r = c.post("/v1/bootstrap", json={"username": "admin2", "password": "adminpass123"}, headers=BT)
chk("bootstrap 重复 409", r.status_code == 409 and r.json()["code"] == "ALREADY_INITIALIZED", r.text)

# ---------- 登录
r = c.post("/v1/auth/login", json={"username": "admin1", "password": "adminpass123"})
chk("登录 200", r.status_code == 200, r.text)
tok1 = r.json()["accessToken"]
account_fields = set(r.json()["user"].keys())
chk("登录 user 恰好五个字段", account_fields == {"id", "username", "displayName", "role", "status"}, account_fields)

r = c.post("/v1/auth/login", json={"username": "admin1", "password": "adminpass123"})
tok2 = r.json()["accessToken"]
chk("两次登录令牌不同", tok1 != tok2)

r = c.post("/v1/auth/login", json={"username": "nobody", "password": "wrongpass1"})
chk("不存在用户名 401 INVALID_CREDENTIALS",
    r.status_code == 401 and r.json()["code"] == "INVALID_CREDENTIALS", r.text)
chk("登录 401 有挑战头", bool(r.headers.get("WWW-Authenticate")), r.headers)

r = c.post("/v1/auth/login", json={"username": "admin1", "password": "short"})
chk("登录短密码 422", r.status_code == 422, r.text)

r = c.post("/v1/auth/login", json={"username": "admin1", "password": "adminpass123", "x": 1})
chk("登录未知字段 422", r.status_code == 422, r.text)

r = c.post("/v1/auth/login", json={"username": "ADMIN1", "password": "adminpass123"})
chk("登录大写用户名 422", r.status_code == 422, r.text)

# 401 优先于 422：无令牌访问 /v1/me 带未知查询参数
r = c.get("/v1/me?foo=1")
chk("无令牌 me 401 先于参数校验", r.status_code == 401, r.text)

# ---------- 注册
r = c.post("/v1/accounts", json={"username": "user_one", "password": "userpass123"})
chk("注册 201", r.status_code == 201 and r.json()["role"] == "member"
    and r.json()["displayName"] == "user_one", r.text)
uid = r.json()["id"]
r = c.post("/v1/accounts", json={"username": "user_one", "password": "otherpass123"})
chk("重名 409 USERNAME_TAKEN", r.status_code == 409 and r.json()["code"] == "USERNAME_TAKEN", r.text)
r = c.post("/v1/accounts", json={"username": "user_two", "password": "userpass123", "role": "admin"})
chk("注册带 role 422", r.status_code == 422, r.text)
r = c.post("/v1/accounts", json={"username": "user_two", "password": "userpass123", "displayName": "  "})
chk("displayName 纯空格 422", r.status_code == 422, r.text)
r = c.post("/v1/accounts", json={"username": "user_two", "password": "userpass123", "displayName": "a\x07b"})
chk("displayName 控制字符 422", r.status_code == 422, r.text)
r = c.post("/v1/accounts", json={"username": "ab", "password": "userpass123"})
chk("用户名过短 422", r.status_code == 422, r.text)
r = c.post("/v1/accounts", json={"username": "user_two", "password": "short"})
chk("注册短密码 422", r.status_code == 422, r.text)

r = c.post("/v1/accounts", json={"username": "user_two", "password": "userpass123", "displayName": "二号"})
chk("注册带显示名 201", r.status_code == 201 and r.json()["displayName"] == "二号", r.text)

# 普通账号登录
r = c.post("/v1/auth/login", json={"username": "user_one", "password": "userpass123"})
utok = r.json()["accessToken"]
UH = h(utok)

r = c.get("/v1/accounts", headers=UH)
chk("普通账号列表 403", r.status_code == 403, r.text)

r = c.get("/v1/accounts?foo=1", headers=UH)
chk("普通账号列表带参数仍 403", r.status_code == 403, r.text)

# 401 优先于 403：无令牌访问 /v1/accounts
r = c.get("/v1/accounts")
chk("无令牌 accounts 401", r.status_code == 401, r.text)

# 403 优先于 422：普通账号写带非法正文
r = c.post("/v1/item", content=b"{bad", headers=UH)
chk("普通用户坏正文 403 先于 400", r.status_code == 403, r.text)

# ---------- 记录
AH = h(tok1)
r = c.post("/v1/item", json={"value": 990}, headers=AH)
chk("新增 201", r.status_code == 201, r.text)
i1 = r.json()["id"]
chk("created 响应只含 id", set(r.json().keys()) == {"id"}, r.text)

r = c.post("/v1/item", json={"value": 990}, headers=AH)
i2 = r.json()["id"]
chk("相同金额生成不同 ID", i1 != i2)

r = c.get("/v1/item", headers=UH)
chk("普通账号列表 200 两条", r.status_code == 200 and len(r.json()["items"]) == 2, r.text)

r = c.get("/v1/item?id=" + i1, headers=UH)
chk("普通账号单条 200", r.status_code == 200 and r.json()["value"] == 990, r.text)

r = c.patch("/v1/item?id=" + i1, json={"value": 1200}, headers=UH)
chk("普通账号修改 403", r.status_code == 403, r.text)

r = c.delete("/v1/item?id=" + i1, headers=UH)
chk("普通账号删除 403", r.status_code == 403, r.text)

r = c.patch("/v1/item?id=" + i1, json={"value": 1200}, headers=AH)
chk("管理员修改 200", r.status_code == 200 and r.json()["value"] == 1200, r.text)

r = c.get("/v1/item?id=" + i1, headers=AH)
chk("读回 1200", r.json()["value"] == 1200, r.text)

r = c.delete("/v1/item?id=" + i2, headers=AH)
chk("删除 204 空体", r.status_code == 204 and r.content == b"", r.text)

r = c.get("/v1/item?id=" + i2, headers=AH)
chk("删后 GET 404", r.status_code == 404, r.text)

r = c.patch("/v1/item?id=" + i2, json={"value": 1}, headers=AH)
chk("删后 PATCH 404", r.status_code == 404, r.text)

r = c.delete("/v1/item?id=" + i2, headers=AH)
chk("删后 DELETE 404", r.status_code == 404, r.text)

r = c.post("/v1/item", json={"value": 1000001}, headers=AH)
chk("超上限 422", r.status_code == 422, r.text)

r = c.post("/v1/item", json={"value": -1}, headers=AH)
chk("负数 422", r.status_code == 422, r.text)

r = c.post("/v1/item", json={"value": None}, headers=AH)
chk("null 422", r.status_code == 422, r.text)

r = c.post("/v1/item", json={"value": 9.9}, headers=AH)
chk("小数 422", r.status_code == 422, r.text)

r = c.post("/v1/item", json={"value": "990"}, headers=AH)
chk("字符串 422", r.status_code == 422, r.text)

r = c.post("/v1/item", json={"value": True}, headers=AH)
chk("布尔 422", r.status_code == 422, r.text)

r = c.post("/v1/item", json={}, headers=AH)
chk("缺 value 422", r.status_code == 422, r.text)

r = c.post("/v1/item", json={"value": 0}, headers=AH)
chk("value 0 允许", r.status_code == 201, r.text)

r = c.post("/v1/item", json={"value": 990.0}, headers=AH)
chk("990.0 允许", r.status_code == 201, r.text)

# ---------- 权限更新
r = c.put("/v1/accounts/%s/access" % uid, json={"role": "admin", "status": "active"}, headers=AH)
chk("提权 200", r.status_code == 200 and r.json()["role"] == "admin", r.text)

r = c.get("/v1/me", headers=UH)
chk("提权后旧令牌仍有效（角色变了但旧令牌没撤？契约说任一变化都撤销）",
    r.status_code == 401, r.text)

r = c.post("/v1/auth/login", json={"username": "user_one", "password": "userpass123"})
utok2 = r.json()["accessToken"]
UH2 = h(utok2)
chk("提权后登录角色 admin", r.json()["user"]["role"] == "admin", r.text)

r = c.get("/v1/accounts", headers=UH2)
chk("提权后可读列表", r.status_code == 200, r.text)

# 降级回 member
r = c.put("/v1/accounts/%s/access" % uid, json={"role": "member", "status": "active"}, headers=AH)
chk("降级 200", r.status_code == 200 and r.json()["role"] == "member", r.text)

r = c.get("/v1/accounts", headers=UH2)
chk("降级后旧令牌 401", r.status_code == 401, r.text)

# 相同值提交，不撤销令牌
r = c.post("/v1/auth/login", json={"username": "user_one", "password": "userpass123"})
utok3 = r.json()["accessToken"]
r = c.put("/v1/accounts/%s/access" % uid, json={"role": "member", "status": "active"}, headers=AH)
chk("相同值 200", r.status_code == 200, r.text)
r = c.get("/v1/me", headers=h(utok3))
chk("相同值不撤令牌", r.status_code == 200, r.text)

# 停用
r = c.put("/v1/accounts/%s/access" % uid, json={"role": "member", "status": "disabled"}, headers=AH)
chk("停用 200", r.status_code == 200 and r.json()["status"] == "disabled", r.text)
r = c.get("/v1/me", headers=h(utok3))
chk("停用后令牌 401", r.status_code == 401, r.text)
r = c.post("/v1/auth/login", json={"username": "user_one", "password": "userpass123"})
chk("停用后登录 401 INVALID_CREDENTIALS",
    r.status_code == 401 and r.json()["code"] == "INVALID_CREDENTIALS", r.text)
r = c.post("/v1/accounts", json={"username": "user_one", "password": "userpass123"})
chk("停用账号仍占用户名 409", r.status_code == 409 and r.json()["code"] == "USERNAME_TAKEN", r.text)

# 重新启用
r = c.put("/v1/accounts/%s/access" % uid, json={"role": "member", "status": "active"}, headers=AH)
chk("重新启用 200", r.status_code == 200, r.text)
r = c.get("/v1/me", headers=h(utok3))
chk("重新启用不恢复旧令牌 401", r.status_code == 401, r.text)

# 改自己被拒 / 初始管理员被拒
r = c.get("/v1/me", headers=AH)
aid = r.json()["id"]
r = c.put("/v1/accounts/%s/access" % aid, json={"role": "member", "status": "active"}, headers=AH)
chk("改自己 403", r.status_code == 403, r.text)
r = c.put("/v1/accounts/%s/access" % aid, json={"role": "member", "status": "active"}, headers=AH)
chk("改初始管理员 403", r.status_code == 403, r.text)
r = c.put("/v1/accounts/nosuch/access", json={"role": "member", "status": "active"}, headers=AH)
chk("不存在账号 404", r.status_code == 404, r.text)
r = c.put("/v1/accounts/%s/access" % uid, json={"role": "seller", "status": "active"}, headers=AH)
chk("不支持角色 422", r.status_code == 422, r.text)
r = c.put("/v1/accounts/%s/access" % uid, json={"role": "member", "status": "paused"}, headers=AH)
chk("非法状态 422", r.status_code == 422, r.text)
r = c.put("/v1/accounts/%s/access" % uid, json={"role": "member"}, headers=AH)
chk("缺 status 422", r.status_code == 422, r.text)
r = c.put("/v1/accounts/%s/access" % uid, json={"role": "member", "status": "active", "x": 1}, headers=AH)
chk("未知字段 422", r.status_code == 422, r.text)

# ---------- 登出
r = c.post("/v1/auth/login", json={"username": "user_one", "password": "userpass123"})
fresh = r.json()["accessToken"]
r = c.post("/v1/auth/logout", headers=h(fresh))
chk("登出 204", r.status_code == 204 and r.content == b"", r.text)
r = c.get("/v1/me", headers=h(fresh))
chk("登出后 me 401", r.status_code == 401, r.text)

# ---------- 查询参数边界
r = c.get("/v1/item?id=%s&id=%s" % (i1, i1), headers=AH)
chk("重复 id 422", r.status_code == 422, r.text)
r = c.get("/v1/item?foo=1", headers=AH)
chk("未知参数 422", r.status_code == 422, r.text)
r = c.get("/v1/item?id=", headers=AH)
chk("空 id 422", r.status_code == 422, r.text)
r = c.get("/v1/item?id=bad!id", headers=AH)
chk("非法 id 422", r.status_code == 422, r.text)
r = c.post("/v1/item?x=1", json={"value": 1}, headers=AH)
chk("POST 带未知参数 422", r.status_code == 422, r.text)


# ---------- 超大指数：Decimal() 抛 InvalidOperation（ArithmeticError），不是 ValueError
_r = c.post("/v1/item", content=b'{"value": 1e9999999999999999999}', headers=AH)
chk("19 位指数 422（不是 500）", _r.status_code == 422 and _r.json()["code"] == "INVALID_REQUEST", _r.text)

_r = c.post("/v1/item", content=b'{"value": 1e-9999999999999999999}', headers=AH)
chk("负 19 位指数 422", _r.status_code == 422, _r.text)

_r = c.post("/v1/item", content=b'{"value": 1e999999999999999999}', headers=AH)
chk("18 位指数 422（范围外）", _r.status_code == 422, _r.text)

_r = c.post("/v1/item", content=b'{"value": 990}', headers=AH)
chk("正常 990 仍 201", _r.status_code == 201, _r.text)

print("通过 %d 项，失败 %d 项" % (ok, fail))
