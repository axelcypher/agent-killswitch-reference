## agent-switch: killswitch for agent write access (own code, see app.py, core.py, worker.py).
FROM python:3.13.18-alpine3.23

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY *.py ./
COPY templates ./templates
COPY static ./static

# mount points of the named volumes: Docker fills a new volume from the image, so they belong to 10101
RUN mkdir -p /data /generated /grants/ssh /ssh-mcp /k3s \
 && chown -R 10101:10101 /data /generated /grants /ssh-mcp /k3s

USER 10101:10101

EXPOSE 8080

ENTRYPOINT ["python", "app.py"]
