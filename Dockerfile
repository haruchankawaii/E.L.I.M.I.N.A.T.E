FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATROLI_DATA_DIR=/app/data \
    PATROLI_DASHBOARD_HOST=0.0.0.0 \
    PATROLI_DASHBOARD_PORT=8765

WORKDIR /app

# Install uv + system dependencies required by Playwright Chromium
RUN pip install --no-cache-dir uv

COPY pyproject.toml README.md ./
COPY patroli ./patroli

RUN uv sync --no-dev \
    && uv run playwright install --with-deps chromium

VOLUME ["/app/data"]
EXPOSE 8765

CMD ["uv", "run", "patroli", "run", "--host", "0.0.0.0", "--port", "8765", "--workers", "150", "--auto-csv-batch", "19"]
