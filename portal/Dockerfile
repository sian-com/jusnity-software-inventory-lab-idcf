FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/vendor:/app

WORKDIR /app
COPY . /app

# 外部パッケージは使わない（標準ライブラリと vendor/ の架空部品だけで動く）
USER 65534:65534
EXPOSE 8000
CMD ["python3", "app.py"]
