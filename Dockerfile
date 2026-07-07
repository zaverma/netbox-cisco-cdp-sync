FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY cdp_netbox_sync.py /app/cdp_netbox_sync.py

ENTRYPOINT ["python", "/app/cdp_netbox_sync.py"]
