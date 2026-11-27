FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY vdome/ ./vdome/
COPY static/ ./static/

LABEL \
    org.opencontainers.image.title="Home Assistant App: VDome" \
    org.opencontainers.image.description="МТС VDome door control and FCM receiver for Home Assistant" \
    org.opencontainers.image.source="https://github.com/theMavl/vdome-home-assistant-addons"

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3).read()"]

CMD ["python", "-B", "-m", "vdome", "--bind", "0.0.0.0", "--port", "8080", "--data-dir", "/data"]
