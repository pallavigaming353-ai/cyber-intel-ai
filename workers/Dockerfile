FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*

# Create unprivileged dedicated worker service user
RUN groupadd -r ciaworker && useradd -r -g ciaworker -m -s /usr/sbin/nologin ciaworker

WORKDIR /worker
RUN pip install --no-cache-dir fastapi>=0.115.0 uvicorn[standard]>=0.30.0

COPY tool_worker.py /worker/tool_worker.py

USER ciaworker
EXPOSE 8080

CMD ["uvicorn", "tool_worker:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "2"]
