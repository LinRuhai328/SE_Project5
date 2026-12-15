"""统一的业务错误：HTTP 状态 + 错误码 + 消息。"""

from __future__ import annotations


class ApiError(Exception):
    """所有可预期的失败都走这里，由 main 里的异常处理器转成 JSON。"""

    def __init__(self, status: int, code: str, message: str, *, www_auth: str | None = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.www_auth = www_auth


# 语义化的构造函数，调用处更好读
def invalid_request(message: str = "参数不符合约定") -> ApiError:
    return ApiError(422, "INVALID_REQUEST", message)


def invalid_json(message: str = "请求正文不是合法 JSON") -> ApiError:
    return ApiError(400, "INVALID_JSON", message)


def unsupported_media(message: str = "正文须为 UTF-8 application/json") -> ApiError:
    return ApiError(415, "UNSUPPORTED_MEDIA_TYPE", message)


def unauthenticated(message: str = "缺少有效的 Bearer 令牌") -> ApiError:
    return ApiError(401, "UNAUTHENTICATED", message, www_auth="Bearer")


def invalid_credentials(message: str = "用户名或密码不正确") -> ApiError:
    return ApiError(401, "INVALID_CREDENTIALS", message,
                    www_auth='CourseLogin realm="common-v1"')


def forbidden(message: str = "没有权限执行该操作") -> ApiError:
    return ApiError(403, "FORBIDDEN", message)


def not_found(message: str = "目标不存在") -> ApiError:
    return ApiError(404, "NOT_FOUND", message)


def username_taken() -> ApiError:
    return ApiError(409, "USERNAME_TAKEN", "用户名已被占用")


def already_initialized() -> ApiError:
    return ApiError(409, "ALREADY_INITIALIZED", "服务已经完成初始化")


def not_initialized() -> ApiError:
    return ApiError(409, "NOT_INITIALIZED", "服务尚未初始化，请先调用 /v1/bootstrap")


def not_ready(message: str = "服务尚未就绪") -> ApiError:
    return ApiError(503, "NOT_READY", message)
