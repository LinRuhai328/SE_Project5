# -*- coding: utf-8 -*-
"""随机 fuzz：随机 JSON 值 + 随机路径/方法，找 500。"""
import json
import os
import random
import secrets
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["DATA_DIR"] = tempfile.mkdtemp()
os.environ["COURSE_BOOTSTRAP_TOKEN"] = secrets.token_urlsafe(32)

from fastapi.testclient import TestClient

from app.main import app

c = TestClient(app, raise_server_exceptions=False)
BT = {"Authorization": "Bearer " + os.environ["COURSE_BOOTSTRAP_TOKEN"]}
c.post("/v1/bootstrap", json={"username": "adm1", "password": "adminpass123"}, headers=BT)
tok = c.post("/v1/auth/login", json={"username": "adm1", "password": "adminpass123"}).json()["accessToken"]
AH = {"Authorization": "Bearer " + tok}

rnd = random.Random(20261219)

SCALARS = [None, True, False, 0, 1, -1, 1.5, 1e308, "", "x", "a" * 200,
           "中文", "🚀", "\x00", "\x1f", " ", "  ", "\n", "a\nb", 10**20, -10**20]


def rand_value(depth=0):
    r = rnd.random()
    if depth > 2 or r < 0.5:
        return rnd.choice(SCALARS)
    if r < 0.75:
        return [rand_value(depth + 1) for _ in range(rnd.randint(0, 3))]
    return {rnd.choice(["value", "id", "role", "status", "username", "password",
                        "displayName", "x", ""]): rand_value(depth + 1)
            for _ in range(rnd.randint(0, 3))}


PATHS = ["/v1/ready", "/v1/bootstrap", "/v1/accounts", "/v1/auth/login", "/v1/auth/logout",
         "/v1/me", "/v1/accounts/u1/access", "/v1/accounts/nosuch/access", "/v1/item",
         "/v1/item?id=I1", "/v1/item?id=nosuch", "/v1/item?id=bad id"]
METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]

crashes = 0
tested = 0
for i in range(1500):
    method = rnd.choice(METHODS)
    path = rnd.choice(PATHS)
    if rnd.random() < 0.5:
        body = json.dumps(rand_value(), default=str).encode()
    else:
        body = None
    headers = {"Content-Type": "application/json"}
    if rnd.random() < 0.7:
        headers.update(AH)
    r = c.request(method, path, content=body, headers=headers)
    tested += 1
    if r.status_code >= 500:
        crashes += 1
        print("500:", method, path, (body or b"")[:120], "->", r.status_code, r.text[:100])

print("随机测试 %d 个请求，500 共 %d" % (tested, crashes))
