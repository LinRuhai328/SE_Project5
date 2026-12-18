"""配置：全部来自环境变量，凭据不落盘到镜像里。"""

from __future__ import annotations

import os
from pathlib import Path

# 题目标识，按实验手册：多人共享记账 = ledger
PROJECT = "ledger"
CONTRACT = "common-v1"

# 注册默认角色与可授予的角色（x-project-roles 里 ledger 的取值）
DEFAULT_ROLE = "member"
ADMIN_ROLE = "admin"
ASSIGNABLE_ROLES = frozenset({"member", "admin"})

# 初始管理员的显示名由接口约定固定
BOOTSTRAP_DISPLAY_NAME = "课程业务管理员"

# 数据目录：容器里挂卷到 /data，本地可用环境变量覆盖
DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
DB_PATH = DATA_DIR / "ledger.db"

# 上限与长度（来自 API 约定的 schema）
USERNAME_MIN, USERNAME_MAX = 3, 32
PASSWORD_MIN, PASSWORD_MAX = 8, 128
VALUE_MIN, VALUE_MAX = 0, 1_000_000

# 启动时报错会写进日志；令牌不进日志
BOOTSTRAP_TOKEN_ENV = "COURSE_BOOTSTRAP_TOKEN"

# 请求正文上限：契约里没有写，这里取一个宽松值，挡住明显的滥用
MAX_BODY_BYTES = 1 << 20
