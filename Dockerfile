FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    FRAUD_DEMO_DATA_DIR=/var/lib/fraud-demo

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src/ ./src/
COPY scripts/docker_smoke.py ./scripts/docker_smoke.py

RUN python -m pip install --no-cache-dir ".[demo]" \
    && groupadd --gid 10001 frauddemo \
    && useradd --uid 10001 --gid frauddemo --create-home \
        --shell /usr/sbin/nologin frauddemo \
    && mkdir -p /var/lib/fraud-demo \
    && chown -R 10001:10001 /var/lib/fraud-demo

USER 10001:10001

EXPOSE 8000

CMD ["python", "-m", "fraud_detection.demo"]
