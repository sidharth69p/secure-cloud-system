FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DB_PATH=/data/secure.db \
    PORT=8080

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY secure_cloud_system.py .

# run as a non-root user; /data is where the database lives (mount a persistent volume here)
RUN useradd --create-home appuser && mkdir /data && chown appuser /data
USER appuser
VOLUME /data

EXPOSE 8080
# 1 worker + threads: the app uses SQLite and an in-memory rate limiter, which need a single process
CMD gunicorn --workers 1 --threads 4 --bind 0.0.0.0:${PORT} "secure_cloud_system:create_app()"
