"""HTTP 入口：快速看一遍顺序。

受保护接口固定为 401 → 403 → 404 → 415 → 400 → 422：
先认人，再看能不能做，再看目标在不在，最后才挑正文的毛病。
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import os
import re
import sqlite3
from decimal import Decimal

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from starlette.datastructures import MutableHeaders
from starlette.requests import ClientDisconnect

from . import config, service, store, validation
from .errors import (ApiError, already_initialized, forbidden, invalid_json,
                     invalid_request, not_found, not_initialized, not_ready,
                     unauthenticated, unsupported_media)

# 契约里 ItemId / AccountId 的 pattern 都是 ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")

# 安全响应头：纯 ASGI 中间件添加，不缓冲正文、不改变流式读取路径
_SECURITY_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
    "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
    "cross-origin-resource-policy": "same-origin",
}


class _SecurityHeadersMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in _SECURITY_HEADERS.items():
                    headers.setdefault(name, value)
            await send(message)

        await self.app(scope, receive, send_with_headers)


@contextlib.asynccontextmanager
async def _lifespan(_app: FastAPI):
    """启动时建表。存储不可用时别让进程退出：/v1/ready 该返回 503 NOT_READY，
    而不是让整个服务起不来（客户端只会看到连接被拒）。"""
    try:
        store.init()
    except Exception:  # noqa: BLE001
        pass
    yield


app = FastAPI(title="多人共享记账 API", version="1.0.0", lifespan=_lifespan,
              docs_url=None, redoc_url=None, openapi_url=None,
              redirect_slashes=False)
app.add_middleware(_SecurityHeadersMiddleware)


@app.exception_handler(sqlite3.Error)
async def _storage_error(_: Request, exc: sqlite3.Error) -> JSONResponse:
    # 数据库读不了（文件损坏、磁盘满、被锁）一律按「未就绪」回 503
    return JSONResponse(status_code=503,
                        content={"code": "NOT_READY", "message": "服务尚未就绪"})


@app.exception_handler(IndexError)
async def _row_shape_error(_: Request, exc: IndexError) -> JSONResponse:
    # sqlite3.Row 取不存在的列会抛 IndexError（表在但列缺、旧 schema）。
    # 和 sqlite3.Error 一样按「结构不可用」回 503，而不是 500
    return JSONResponse(status_code=503,
                        content={"code": "NOT_READY", "message": "服务尚未就绪"})


@app.exception_handler(ApiError)
async def _api_error(_: Request, exc: ApiError) -> JSONResponse:
    headers = {}
    if exc.www_auth:
        headers["WWW-Authenticate"] = exc.www_auth
    return JSONResponse(status_code=exc.status,
                        content={"code": exc.code, "message": exc.message},
                        headers=headers)


# ---------------------------------------------------------------- 公共工具


def _bearer(request: Request) -> str:
    header = request.headers.get("authorization", "")
    parts = header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise unauthenticated()
    return parts[1].strip()


def _caller(request: Request):
    return service.authenticate(_bearer(request))


def _require_admin(account) -> None:
    if account["role"] != config.ADMIN_ROLE:
        raise forbidden("需要业务管理员权限")


async def _read_json(request: Request) -> dict:
    """按 UTF-8 JSON 解析，拒绝重复键。"""
    ctype = (request.headers.get("content-type") or "").lower()
    media, _, params = ctype.partition(";")
    if media.strip() != "application/json":
        raise unsupported_media()
    for part in params.split(";"):
        name, _, value = part.strip().partition("=")
        if name.strip() == "charset":
            charset = value.strip().strip('"')
            if charset not in ("utf-8", "utf8"):
                raise unsupported_media("正文须为 UTF-8 JSON")
    # 先看 Content-Length：声明了超大正文就别读进内存了
    declared = request.headers.get("content-length")
    if declared:
        try:
            if int(declared) > config.MAX_BODY_BYTES:
                raise ApiError(413, "PAYLOAD_TOO_LARGE", "请求正文过大")
        except ValueError:
            pass
    # 没有 Content-Length（分块传输）时，边读边数
    chunks = []
    total = 0
    try:
        async for chunk in request.stream():
            total += len(chunk)
            if total > config.MAX_BODY_BYTES:
                raise ApiError(413, "PAYLOAD_TOO_LARGE", "请求正文过大")
            chunks.append(chunk)
    except ClientDisconnect:
        # 客户端在正文传完前断开：按「正文不完整」处理，别让 ASGI 层抛未处理异常
        raise invalid_json("请求正文不完整")
    raw = b"".join(chunks)
    if not raw:
        raise invalid_json("请求正文为空")

    def no_dupes(pairs):
        seen = {}
        for k, v in pairs:
            if k in seen:
                raise _DuplicateKey(k)
            seen[k] = v
        return seen

    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=no_dupes,
                          parse_constant=_bad_constant, parse_float=Decimal,
                          parse_int=Decimal)
    except UnicodeDecodeError:
        raise invalid_json("正文不是 UTF-8")
    except _DuplicateKey:
        raise invalid_json("JSON 中存在重复字段")
    except RecursionError:
        raise invalid_json("JSON 嵌套过深")
    except ArithmeticError:
        # Decimal 的指数超出自身范围时抛 decimal.InvalidOperation（ArithmeticError），
        # 它是合法 JSON 数字但服务端表示不了 —— 按「取值不合规」处理
        raise invalid_request("数值超出服务端可表示范围")
    except (json.JSONDecodeError, ValueError):
        raise invalid_json()
    if not isinstance(data, dict):
        raise invalid_request("正文须为 JSON 对象")
    return data


def _query_params(request: Request, allowed: tuple[str, ...]) -> dict:
    """契约：/v1/item 只接受列出的查询参数，重复或未知参数返回 422。"""
    seen = {}
    for key, value in request.query_params.multi_items():
        if key not in allowed:
            raise invalid_request("含不支持的查询参数")
        if key in seen:
            raise invalid_request("含重复的查询参数")
        seen[key] = value
    return seen


def _item_id(value: str) -> str:
    if not value:
        raise invalid_request("id 不能为空")
    if not ID_RE.fullmatch(value):
        raise invalid_request("id 格式不符合约定")
    return value


class _DuplicateKey(Exception):
    def __init__(self, key: str):
        self.key = key


def _bad_constant(name: str):
    """JSON 标准没有 NaN / Infinity 字面量，遇到就按损坏 JSON 处理。"""
    raise invalid_json("JSON 中含不允许的常量")


# ---------------------------------------------------------------- 8 个账号操作


@app.get("/v1/ready")
def ready(request: Request) -> dict:
    # 契约：只接受各操作列出的查询参数，重复或未知参数返回 422。
    # /v1/ready 没有声明查询参数，所以任何参数都该被拒。
    _query_params(request, ())
    try:
        return service.ready()
    except Exception:  # noqa: BLE001
        # 不把异常原文给客户端：可能是路径、SQL 之类的内部细节
        raise not_ready()


@app.post("/v1/bootstrap", status_code=201)
async def bootstrap(request: Request) -> dict:
    token = _bearer(request)
    expected = os.environ.get(config.BOOTSTRAP_TOKEN_ENV, "")
    # hmac.compare_digest 不接受含非 ASCII 的 str；按 bytes 比，顺便让任何
    # 非 ASCII 令牌自然判为不匹配，而不是抛 TypeError 变 500。
    # 环境变量里可能有非法字节（surrogateescape 出来的代理项），
    # 那种情况下 encode 会抛 UnicodeEncodeError —— 一样按「不匹配」处理
    try:
        expected_bytes = expected.encode("utf-8")
        token_bytes = token.encode("utf-8")
    except UnicodeEncodeError:
        raise unauthenticated("初始化令牌不正确")
    if not expected or not hmac.compare_digest(token_bytes, expected_bytes):
        raise unauthenticated("初始化令牌不正确")
    if service.is_initialized():
        raise already_initialized()
    _query_params(request, ())
    body = await _read_json(request)
    validation.require_fields(body, ("username", "password"), ("username", "password"))
    username = validation.check_username(body["username"])
    password = validation.check_password(body["password"])
    return await asyncio.to_thread(service.bootstrap, username, password)


@app.post("/v1/accounts", status_code=201)
async def register(request: Request) -> dict:
    if not service.is_initialized():
        raise not_initialized()
    _query_params(request, ())
    body = await _read_json(request)
    validation.require_fields(body, ("username", "password"),
                              ("username", "password", "displayName"))
    username = validation.check_username(body["username"])
    password = validation.check_password(body["password"])
    display = None
    if "displayName" in body:
        display = validation.check_display_name(body["displayName"])
    return await asyncio.to_thread(service.register, username, password, display)


@app.post("/v1/auth/login")
async def login(request: Request) -> dict:
    _query_params(request, ())
    body = await _read_json(request)
    validation.require_fields(body, ("username", "password"), ("username", "password"))
    username = validation.check_username(body["username"])
    password = validation.check_password(body["password"])
    return await asyncio.to_thread(service.login, username, password)


@app.get("/v1/me")
def me(request: Request) -> dict:
    account = _caller(request)
    _query_params(request, ())
    return service._account(account)


@app.post("/v1/auth/logout", status_code=204)
def logout(request: Request) -> Response:
    token = _bearer(request)
    service.authenticate(token)
    _query_params(request, ())
    service.logout(token)
    return Response(status_code=204)


@app.get("/v1/accounts")
def list_accounts(request: Request) -> dict:
    account = _caller(request)
    _require_admin(account)
    _query_params(request, ())
    return service.list_accounts()


@app.put("/v1/accounts/{account_id}/access")
async def update_access(account_id: str, request: Request) -> dict:
    account = _caller(request)
    _require_admin(account)
    if not ID_RE.fullmatch(account_id):
        raise invalid_request("accountId 格式不符合约定")
    with store.read() as conn:
        target = conn.execute(
            "SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if target is None:
        raise not_found("账号不存在")
    if account_id == account["id"] or target["is_bootstrap"]:
        raise forbidden("不能修改自己的角色或状态，也不能修改初始业务管理员")
    _query_params(request, ())
    body = await _read_json(request)
    validation.require_fields(body, ("role", "status"), ("role", "status"))
    role = validation.check_role(body["role"])
    status = validation.check_status(body["status"])
    return await asyncio.to_thread(service.update_access, account, account_id, role, status)


# ---------------------------------------------------------------- 5 个记录操作


@app.post("/v1/item", status_code=201)
async def create_item(request: Request) -> dict:
    account = _caller(request)
    _require_admin(account)
    _query_params(request, ())
    body = await _read_json(request)
    validation.require_fields(body, ("value",), ("value",))
    return await asyncio.to_thread(service.create_item,
                                   validation.check_value(body["value"]))


@app.get("/v1/item")
def get_item(request: Request) -> dict:
    _caller(request)
    params = _query_params(request, ("id",))
    item_id = params.get("id")
    if item_id is None:
        return service.list_items()
    return service.get_item(_item_id(item_id))


@app.patch("/v1/item")
async def patch_item(request: Request) -> dict:
    account = _caller(request)
    _require_admin(account)
    params = _query_params(request, ("id",))
    if "id" not in params:
        raise invalid_request("缺少查询参数 id")
    item_id = _item_id(params["id"])
    body = await _read_json(request)
    validation.require_fields(body, ("value",), ("value",))
    return await asyncio.to_thread(service.patch_item, item_id,
                                   validation.check_value(body["value"]))


@app.delete("/v1/item", status_code=204)
def delete_item(request: Request) -> Response:
    account = _caller(request)
    _require_admin(account)
    params = _query_params(request, ("id",))
    if "id" not in params:
        raise invalid_request("缺少查询参数 id")
    service.delete_item(_item_id(params["id"]))
    return Response(status_code=204)


# uvicorn 的入口：python -m app.main
def main() -> None:
    import uvicorn
    # server_header=False：响应里不带 Server 头，别把服务器版本告诉外面
    uvicorn.run(app, host="0.0.0.0", port=8080, log_level="info",
                server_header=False)


if __name__ == "__main__":
    main()
