# Build context: the repository root (the image also needs migrations, rules and integrations).
# PYTHON_IMAGE can point to a mirror, or to a base image that trusts a company CA.
ARG PYTHON_IMAGE=python:3.12-slim
FROM ${PYTHON_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /srv/backend

COPY backend/requirements.lock ./
RUN pip install --require-hashes -r requirements.lock

COPY clickhouse/migrations /srv/clickhouse/migrations
COPY postgres/migrations /srv/postgres/migrations
COPY rules /srv/rules
COPY normalizers /srv/normalizers
COPY integrations /srv/integrations
COPY compliance /srv/compliance
COPY reporting /srv/reporting
COPY playbooks /srv/playbooks
COPY backend/app ./app

RUN groupadd --gid 10001 app \
    && useradd --system --uid 10001 --gid 10001 --no-create-home app \
    && install -d -o app -g app -m 700 /var/lib/orisoc/spool
USER app

EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=6 \
    CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/readyz', timeout=4)"]
# Only nginx can reach this port, so its X-Forwarded-For header can be trusted.
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", \
     "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
