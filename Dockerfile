FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PW_POCKET_DB=/data/pwpocket.sqlite3 \
    PW_POCKET_CONTAINER=1

WORKDIR /app

COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt 'gunicorn>=23,<24' \
    && groupadd --system --gid 10001 pwpocket \
    && useradd --system --uid 10001 --gid pwpocket --home-dir /nonexistent pwpocket \
    && mkdir -p /data \
    && chown 10001:10001 /data

COPY --chown=10001:10001 app.py ./app.py
COPY --chown=10001:10001 templates ./templates
COPY --chown=10001:10001 static ./static

USER 10001:10001
EXPOSE 5000

CMD ["gunicorn", "--bind=0.0.0.0:5000", "--workers=1", "--threads=4", "--timeout=60", "--access-logfile=-", "--error-logfile=-", "app:app"]
