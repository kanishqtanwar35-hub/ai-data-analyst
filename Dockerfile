FROM python:3.11-slim AS builder
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

FROM python:3.11-slim
RUN useradd -m -u 1000 appuser
WORKDIR /app

COPY --from=builder /install /usr/local
COPY --chown=appuser:appuser . .

# /app is created by WORKDIR as root, so appuser cannot create directories in
# it. The database is seeded at runtime into data/, so that must exist and be
# owned before the USER switch or the first write fails with EACCES.
RUN mkdir -p /app/logs /app/artifacts /app/data \
    && chown -R appuser:appuser /app

USER appuser
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

# Seed at build time so the container starts ready. No `|| true`: an image that
# builds "successfully" with no database deploys and 503s every request.
RUN python -c "from src.analyst.db.schema import seed; seed('data/analytics.db')"

EXPOSE 7860
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "7860"]
