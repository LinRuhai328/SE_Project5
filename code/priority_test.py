# -*- coding: utf-8 -*-
"""多错并存时的优先级：按契约「401 → 403 → 404 → 415 → 400 → 422」逐条对。

每个用例都是一个请求里同时带两种以上错误，看实现先报哪个。
"""
import os
import secrets
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="lab5prio_")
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
        print("  FAIL", name, str(extra)[:200])


c.post("/v1/bootstrap", json={"username": "adm1", "password": "adminpass123"}, headers=BT)
r = c.post("/v1/auth/login", json={"username": "adm1", "password": "adminpass123"})
tok = r.json()["accessToken"]
AH = {"Authorization": "Bearer " + tok}
c.post("/v1/accounts", json={"username": "mem1", "password": "memberpass123"})
r = c.post("/v1/auth/login", json={"username": "mem1", "password": "memberpass123"})
utok = r.json()["accessToken"]
UH = {"Authorization": "Bearer " + utok}

# ---- 401 组：无令牌 / 错令牌 + 其他错误

r = c.post("/v1/item", json={"value": -1})              # 无令牌 + 422
chk("无令牌+坏value -> 401", r.status_code == 401, r.text)

r = c.post("/v1/item", content=b"{bad")                  # 无令牌 + 400
chk("无令牌+坏JSON -> 401", r.status_code == 401, r.text)

r = c.post("/v1/item", content=b"x", headers={"Content-Type": "text/plain"})  # 无令牌 + 415
chk("无令牌+415 -> 401", r.status_code == 401, r.text)

r = c.get("/v1/item?foo=1")                              # 无令牌 + 422
chk("无令牌+未知参数 -> 401", r.status_code == 401, r.text)

r = c.get("/v1/me", headers={"Authorization": "Bearer bogus"})
chk("错令牌 -> 401", r.status_code == 401, r.text)

# ---- 403 组
r = c.post("/v1/item", json={"value": -1}, headers=UH)   # 普通用户 + 422
chk("普通用户+坏value -> 403", r.status_code == 403, r.text)

r = c.post("/v1/item", content=b"{bad", headers=UH)      # 普通用户 + 400
chk("普通用户+坏JSON -> 403", r.status_code == 403, r.text)

r = c.post("/v1/item", content=b"x", headers={**UH, "Content-Type": "text/plain"})
chk("普通用户+415 -> 403", r.status_code == 403, r.text)

r = c.patch("/v1/item", json={"value": 1}, headers=UH)   # 普通用户 + 缺 id
chk("普通用户+PATCH缺id -> 403", r.status_code == 403, r.text)

r = c.delete("/v1/item", headers=UH)                     # 普通用户 + 缺 id
chk("普通用户+DELETE缺id -> 403", r.status_code == 403, r.text)

r = c.put("/v1/accounts/nosuch/access", json={"role": "member", "status": "active"}, headers=UH)
chk("普通用户+不存在的账号 -> 403", r.status_code == 403, r.text)

# ---- 404 组
r = c.patch("/v1/item?id=nosuch", json={"value": -1}, headers=AH)   # 404 + 422
# 契约："对其余错误，评测不限定先报告哪一项"，故 404 或 422 都算合规
chk("改不存在+坏value -> 404/422", r.status_code in (404, 422), r.text)

r = c.delete("/v1/item?id=nosuch")                                    # 401 + 404
chk("无令牌+删不存在 -> 401", r.status_code == 401, r.text)

r = c.put("/v1/accounts/nosuch/access", json={"role": "bad", "status": "x"}, headers=AH)
chk("改不存在+坏正文 -> 404", r.status_code == 404, r.text)

# ---- 415 / 400 / 422 组
r = c.post("/v1/item", json={"value": 1},
           headers={"Authorization": "Bearer " + tok, "Content-Type": "text/plain"})
chk("管理员+415 -> 415", r.status_code == 415, r.text)

r = c.post("/v1/item", content=b"{bad", headers={**AH, "Content-Type": "application/json"})
chk("管理员+400 -> 400", r.status_code == 400, r.text)

r = c.post("/v1/item", json={"value": 1}, headers=AH)   # 缺 Content-Type 的 JSON 请求
chk("FastAPI 默认 Content-Type -> 200/201?", r.status_code in (201, 415), r.text[:100])

# ---- 422 的细节排序
r = c.post("/v1/item", json={"value": -1}, headers=AH)
chk("value 越界 -> 422", r.status_code == 422, r.text)

r = c.post("/v1/item", json={}, headers=AH)
chk("缺 value -> 422", r.status_code == 422, r.text)

# ---- 登录接口：401 优先于 422？
r = c.post("/v1/auth/login", json={"username": "bad user", "password": "123"})
chk("登录格式错 -> 422", r.status_code == 422, r.text)

# ---- 特殊：bootstrap 已有管理员时，坏令牌仍是 401
r = c.post("/v1/bootstrap", json={"username": "adm1", "password": "adminpass123"},
           headers={"Authorization": "Bearer wrong"})
chk("已初始化+错令牌 -> 401", r.status_code == 401, r.text)

r = c.post("/v1/bootstrap", json={"username": "adm1", "password": "adminpass123"}, headers=BT)
chk("已初始化+对令牌 -> 409", r.status_code == 409, r.text)

print("通过 %d 项，失败 %d 项" % (ok, fail))
