FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=America/New_York \
    DATA_DIR=/data \
    RECORDINGS_DIR=/recordings \
    PATCH_NVENC_PROBE=true \
    EXPOSE_TRUCK_PORTS=false

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/

# UID/GID 1000 matches the default PUID/PGID used for truck folders.
RUN groupadd --gid 1000 fleet \
    && useradd --uid 1000 --gid fleet --home-dir /app --no-create-home --shell /usr/sbin/nologin fleet \
    && mkdir -p /data /recordings \
    && chown -R 1000:1000 /data /recordings

USER 1000:1000

VOLUME ["/data"]

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8090/api/health', timeout=4).status == 200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8090"]
