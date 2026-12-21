# 多人共享记账 —— HTTP API 与 Docker 容器化

![Lab 5 CI](https://github.com/LinRuhai328/SE_Project5/actions/workflows/ci.yml/badge.svg)

实验五的代码与报告。把前序实验（实验三/四）的记账系统从命令行接到 HTTP 上：
8 个账号相关操作 + 5 个业务记录操作，按课程公共 API 约定 `common-v1`（`project = ledger`）实现，
打包成离线可构建的 Docker 镜像。

- 语言 / 存储：Python 3.12、SQLite（标准库 `sqlite3`，数据库在 `/data/ledger.db`）
- 框架：FastAPI 0.115.6 + Uvicorn 0.34.0（依赖都打在 `code/wheels/` 里，离线安装）
- 完整报告：`实验报告.pdf`（30 页，含 53 条书签）

## 目录

```
实验5_251220139_李睿豪.zip/
├── 实验报告.pdf
└── code/                   ← 构建上下文根目录
    ├── Dockerfile
    ├── .dockerignore
    ├── requirements.txt     fastapi==0.115.6 / uvicorn==0.34.0
    ├── wheels/              12 个 .whl（linux/amd64，Python 3.12）
    ├── app/
    │   ├── main.py          HTTP 层：12 个路由（13 个操作）、错误顺序、异常处理
    │   ├── service.py       业务：账号、令牌、业务记录
    │   ├── store.py         SQLite：建表、事务、自增 ID、meta
    │   ├── validation.py    字段校验：用户名 pattern、密码长度、value 范围
    │   ├── security.py      pbkdf2_hmac 口令哈希、随机令牌
    │   ├── errors.py        错误码（ApiError）
    │   ├── config.py        常量
    │   └── __init__.py
    ├── selftest.py          51 项自测（TestClient）
    ├── contract_test.py     87 项契约边界
    ├── edge_test.py         80 项边界（OWASP 视角）
    ├── priority_test.py     22 项多错并存优先级
    └── fuzz_test.py         1500 个随机请求找 500
```

## 接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/v1/ready` | 就绪检查：`ready` / `contract` / `project` / `initialized` |
| POST | `/v1/bootstrap` | 用 `COURSE_BOOTSTRAP_TOKEN` 建首个业务管理员 |
| POST | `/v1/accounts` | 注册普通账号（`role = member`） |
| POST | `/v1/auth/login` | 登录，返回 `accessToken` |
| GET | `/v1/me` | 当前账号的五个公开字段 |
| POST | `/v1/auth/logout` | 登出（204） |
| GET | `/v1/accounts` | 账号列表（仅 admin，按 ID 升序） |
| PUT | `/v1/accounts/{accountId}/access` | 改角色 / 状态（仅 admin） |
| POST | `/v1/item` | 新增一条记录（`{"value": 990}`，单位分） |
| GET | `/v1/item` | 省略 `id` 是列表，带 `id` 是单条 |
| PATCH | `/v1/item?id=` | 改金额 |
| DELETE | `/v1/item?id=` | 删记录（204） |

错误响应的固定顺序：**401 → 403 → 404 → 415 → 400 → 422**（先认人，再看能不能做，再看目标在不在，最后才挑正文的毛病）。

## 运行

离线构建（评测机就是这样构建的）：

```bash
cd code
docker build --platform linux/amd64 -t lab5:local .
```

启动：

```bash
COURSE_BOOTSTRAP_TOKEN=$(python -c 'import secrets; print(secrets.token_urlsafe(32))')
docker run -d --name course-lab -p 127.0.0.1:8080:8080 \
  --mount source=course-data,target=/data \
  -e COURSE_BOOTSTRAP_TOKEN lab5:local
```

就绪检查与初始化：

```bash
curl -s http://127.0.0.1:8080/v1/ready
# {"ready":true,"contract":"common-v1","project":"ledger","initialized":false}

curl -s -X POST http://127.0.0.1:8080/v1/bootstrap \
  -H "Authorization: Bearer $COURSE_BOOTSTRAP_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"username":"course_admin","password":"adminpass123"}'
```

`/data` 挂到命名卷上，删容器重建（同一个卷挂回去）数据还在。

## 测试

```bash
cd code
python selftest.py        # 51 项
python contract_test.py   # 87 项
python edge_test.py       # 80 项
python priority_test.py   # 22 项
python fuzz_test.py       # 1500 个随机请求
```

分支覆盖率（coverage 7.17.2，--branch，四个脚本合并）：**94%**（594 条语句 / 164 个分支），main.py 95%。CI 里用 --fail-under=94 卡住。

合计 **240 项断言 + 1500 个随机请求**，全部通过。另用课程离线评测器跑公开样例 **6/6**，
在线评测平台（oj.yifeizhang.top）提交同一份 ZIP 也是 **6/6**（回执 `3919aa9fc0da19277b555582`）。

## 规模

| 部分 | 行数 |
| --- | --- |
| 应用代码（`app/*.py`，8 个文件） | 1000（含空行；非空 783） |
| 5 个测试脚本 | 1133 |
| wheels | 12 个包，3.3 MB |

镜像 220 MB（`python:3.12-slim` 基础 130 MB 左右，其余是依赖）。
