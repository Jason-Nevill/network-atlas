# The web page
FROM node:22-bookworm-slim AS web
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# The program
FROM python:3.13-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends nmap iproute2 iputils-ping && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.lock ./
RUN pip install --no-cache-dir -r requirements.lock
COPY atlas/ atlas/
COPY --from=web /src/atlas/web/ atlas/web/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 NETWORK_ATLAS_DATA=/data/atlas.db
VOLUME /data
HEALTHCHECK --interval=60s --timeout=5s --start-period=20s CMD ["python", "-c", "import os, urllib.request as u; u.urlopen('http://127.0.0.1:' + os.environ.get('NETWORK_ATLAS_PORT', '8095') + '/health', timeout=4)"]
ENTRYPOINT ["python", "-m", "atlas"]
CMD ["serve"]
