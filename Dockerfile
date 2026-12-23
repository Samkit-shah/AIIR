# Dependencies are installed from the hashed lock file, so every build gets the same versions.
FROM python:3.12-slim AS build
WORKDIR /src
COPY requirements.lock ./
RUN python -m venv /opt/aiir && /opt/aiir/bin/pip install --no-cache-dir --require-hashes -r requirements.lock
COPY pyproject.toml README.md LICENSE ./
COPY aiir ./aiir
RUN /opt/aiir/bin/pip install --no-cache-dir --no-deps .

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 AIIR_DB=/data/aiir.db PATH=/opt/aiir/bin:$PATH
COPY --from=build /opt/aiir /opt/aiir
RUN useradd --create-home --uid 10001 aiir && mkdir -p /data && chown aiir /data
USER aiir
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"
# Listening on every interface requires AIIR_ADMIN_PASSWORD (or an explicit AIIR_ALLOW_NO_AUTH=1).
CMD ["aiir", "serve", "--host", "0.0.0.0", "--port", "8000"]
