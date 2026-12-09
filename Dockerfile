# VAULT for local development (docker-compose.yml). Production servers use deploy/install.sh, not this image.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# ping: the Dashboard reachability monitor runs the system ping command
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# docker-compose.yml mounts the project folder over /app, so a code change needs only a restart, not a rebuild
COPY . .

EXPOSE 8000
# radius_init: VAULT's own tables and access-level groups in the RADIUS database (safe to run again)
CMD ["sh", "-c", "python manage.py migrate --noinput && python manage.py radius_init && python manage.py collectstatic --noinput -v 0 && python manage.py serve --host 0.0.0.0 --port 8000"]
