FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 AIIR_DB=/data/aiir.db
WORKDIR /app
COPY pyproject.toml README.md ./
COPY aiir ./aiir
RUN pip install --no-cache-dir . && useradd --create-home --uid 10001 aiir && mkdir -p /data && chown aiir /data
USER aiir
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz')"
CMD ["aiir", "serve", "--host", "0.0.0.0", "--port", "8000"]
