## ssh-mcp: SSH to the homelab devices behind the killswitch (own code, see server.py).
FROM python:3.13.18-alpine3.23

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py ./

# mount point of the volume ssh-mcp-data (public key, pinned host keys)
RUN mkdir -p /data && chown 10101:10101 /data

USER 10101:10101

EXPOSE 8000

ENTRYPOINT ["python", "server.py"]
