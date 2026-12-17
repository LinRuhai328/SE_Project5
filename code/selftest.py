"""本地自测：用 TestClient 走完 13 个操作和常见错误分支。"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DATA = tempfile.mkdtemp(prefix="lab5_")
os.environ["DATA_DIR"] = DATA
import secrets
os.environ["COURSE_BOOTSTRAP_TOKEN"] = secrets.token_urlsafe(32)

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

c = TestClient(app)
BT = {"Authorization": "Bearer " + os.environ["COURSE_BOOTSTRAP_TOKEN"]}

ok = fail = 0


def check(name, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print("  PASS", name)
    else:
        fail += 1
        print("  FAIL", name, extra)


# 1 ready（空库）
r = c.get("/v1/ready")
j = r.json()
check("ready 200", r.status_code == 200 and j["initialized"] is False and j["project"] == "ledger", j)

# 2 bootstrap 错误令牌
r = c.post("/v1/bootstrap", json={"username": "admin1", "password": "adminpass123"},
           headers={"Authorization": "Bearer wrong"})
check("bootstrap 错令牌 401", r.status_code == 401 and r.json()["code"] == "UNAUTHENTICATED", r.text)

# 3 bootstrap 成功
r = c.post("/v1/bootstrap", json={"username": "course_admin", "password": "adminpass123"}, headers=BT)
j = r.json()
check("bootstrap 201", r.status_code == 201 and j["role"] == "admin" and j["displayName"] == "课程业务管理员", r.text)

# 4 重复 bootstrap
r = c.post("/v1/bootstrap", json={"username": "x1x", "password": "adminpass123"}, headers=BT)
check("bootstrap 重复 409", r.status_code == 409 and r.json()["code"] == "ALREADY_INITIALIZED", r.text)

# 5 ready initialized
r = c.get("/v1/ready")
check("ready initialized", r.json()["initialized"] is True, r.text)

# 6 登录（错密码 / 对密码）
r = c.post("/v1/auth/login", json={"username": "course_admin", "password": "wrongpass1"})
check("登录错密码 401", r.status_code == 401 and r.json()["code"] == "INVALID_CREDENTIALS", r.text)
r = c.post("/v1/auth/login", json={"username": "course_admin", "password": "adminpass123"})
j = r.json()
check("登录 200", r.status_code == 200 and j["tokenType"] == "Bearer" and j["user"]["role"] == "admin", r.text)
admin_token = j["accessToken"]
AH = {"Authorization": "Bearer " + admin_token}

# 7 me
r = c.get("/v1/me", headers=AH)
check("me 200", r.status_code == 200 and r.json()["username"] == "course_admin", r.text)

# 8 注册普通账号
r = c.post("/v1/accounts", json={"username": "lab_member", "password": "memberpass123"})
j = r.json()
check("注册 201", r.status_code == 201 and j["role"] == "member" and j["displayName"] == "lab_member", r.text)
member_id = j["id"]

# 9 重名 409
r = c.post("/v1/accounts", json={"username": "lab_member", "password": "memberpass123"})
check("重名 409", r.status_code == 409 and r.json()["code"] == "USERNAME_TAKEN", r.text)

# 10 带 role 字段 422
r = c.post("/v1/accounts", json={"username": "evil", "password": "evilpass123", "role": "admin"})
check("未知字段 422", r.status_code == 422 and r.json()["code"] == "INVALID_REQUEST", r.text)

# 11 普通账号读账号列表 403
r = c.post("/v1/auth/login", json={"username": "lab_member", "password": "memberpass123"})
member_token = r.json()["accessToken"]
MH = {"Authorization": "Bearer " + member_token}
r = c.get("/v1/accounts", headers=MH)
check("普通用户列表 403", r.status_code == 403 and r.json()["code"] == "FORBIDDEN", r.text)

# 12 管理员列表 200
r = c.get("/v1/accounts", headers=AH)
check("管理员列表 200", r.status_code == 200 and len(r.json()["items"]) == 2, r.text)

# 13 新增两条 990
r1 = c.post("/v1/item", json={"value": 990}, headers=AH)
r2 = c.post("/v1/item", json={"value": 990}, headers=AH)
check("新增两条 201", r1.status_code == 201 and r2.status_code == 201 and r1.json()["id"] != r2.json()["id"], r1.text)
i1, i2 = r1.json()["id"], r2.json()["id"]

# 14 普通用户读列表 200
r = c.get("/v1/item", headers=MH)
check("普通用户读列表 200", r.status_code == 200 and len(r.json()["items"]) == 2, r.text)

# 15 普通用户改 403
r = c.patch("/v1/item?id=" + i1, json={"value": 1200}, headers=MH)
check("普通用户改 403", r.status_code == 403, r.text)

# 16 管理员改 200
r = c.patch("/v1/item?id=" + i1, json={"value": 1200}, headers=AH)
check("管理员改 200", r.status_code == 200 and r.json()["value"] == 1200, r.text)

# 17 删除 i2
r = c.delete("/v1/item?id=" + i2, headers=AH)
check("删除 204", r.status_code == 204 and r.text == "", r.text)

# 18 再查 404
r = c.get("/v1/item?id=" + i2, headers=AH)
check("删除后 404", r.status_code == 404 and r.json()["code"] == "NOT_FOUND", r.text)

# 19 缺 value 422
r = c.post("/v1/item", json={}, headers=AH)
check("缺 value 422", r.status_code == 422 and r.json()["code"] == "INVALID_REQUEST", r.text)

# 20 重复 JSON 键 400
r = c.post("/v1/item", content=b'{"value":1,"value":2}',
           headers={"Authorization": "Bearer " + admin_token, "Content-Type": "application/json"})
check("重复键 400", r.status_code == 400 and r.json()["code"] == "INVALID_JSON", r.text)

# 21 非 JSON Content-Type 415
r = c.post("/v1/item", content=b"value=1",
           headers={"Authorization": "Bearer " + admin_token, "Content-Type": "text/plain"})
check("415", r.status_code == 415 and r.json()["code"] == "UNSUPPORTED_MEDIA_TYPE", r.text)

# 22 登出 204，再用该令牌 401
r = c.post("/v1/auth/logout", headers=MH)
check("登出 204", r.status_code == 204, r.text)
r = c.get("/v1/me", headers=MH)
check("登出后 401", r.status_code == 401 and r.headers.get("WWW-Authenticate") == "Bearer", r.text)

# 23 授予管理员角色
r = c.put("/v1/accounts/%s/access" % member_id, json={"role": "admin", "status": "active"}, headers=AH)
check("授权 200", r.status_code == 200 and r.json()["role"] == "admin", r.text)

# 24 改初始管理员被拒
admin_id = c.get("/v1/me", headers=AH).json()["id"]
r = c.put("/v1/accounts/%s/access" % admin_id, json={"role": "member", "status": "active"}, headers=AH)
check("改初始管理员 403", r.status_code == 403, r.text)

# 25 未见过的账号 404
r = c.put("/v1/accounts/u999/access", json={"role": "member", "status": "active"}, headers=AH)
check("改不存在 404", r.status_code == 404, r.text)

print()
print("通过 %d 项，失败 %d 项" % (ok, fail))
