FROM python:3.12-slim

WORKDIR /app
ENV PYTHONUNBUFFERED=1

# 依赖与离线包先拷，改业务代码时这两层能复用缓存
COPY requirements.txt .
COPY wheels/ /wheels/
RUN python -m pip install --no-cache-dir --no-index --find-links=/wheels -r requirements.txt

# 数据目录给普通用户，容器里不以 root 跑
RUN useradd --create-home appuser && mkdir -p /data && chown appuser:appuser /data

COPY app/ ./app/
USER appuser

EXPOSE 8080
CMD ["python", "-m", "app.main"]
