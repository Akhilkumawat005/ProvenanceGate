FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    POLICY_PATH=/app/policies/provenancegate.cedar \
    DEMO_EMBEDDER=hash

WORKDIR /app

COPY pyproject.toml ./
COPY policies ./policies
COPY src ./src

RUN pip install --no-cache-dir --upgrade pip "setuptools>=84.1.0" \
    && pip install --no-cache-dir . \
    && useradd --create-home --shell /usr/sbin/nologin pgate \
    && chown -R pgate:pgate /app

USER pgate

EXPOSE 8000

CMD ["sh", "-c", "uvicorn provenancegate.api.app:app --host 0.0.0.0 --port ${PORT:-8000}"]