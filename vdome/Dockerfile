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

CMD ["python", "-B", "-m", "vdome", "--bind", "0.0.0.0", "--port", "8080", "--data-dir", "/data"]
