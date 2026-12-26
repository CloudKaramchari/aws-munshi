# The dashboard is plain files, so it is built once for every platform.
FROM --platform=$BUILDPLATFORM node:20-alpine AS dashboard
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim
LABEL org.opencontainers.image.title="AWS Munshi" \
      org.opencontainers.image.description="Self-hosted AWS inventory, cost, risk and IAM audit dashboard for one organisation" \
      org.opencontainers.image.source="https://github.com/CloudKaramchari/aws-munshi" \
      org.opencontainers.image.vendor="Cloud Karamchari" \
      org.opencontainers.image.licenses="Apache-2.0"
WORKDIR /app/backend
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/munshi ./munshi
COPY backend/scripts ./scripts
COPY --from=dashboard /src/dist /app/frontend/dist
COPY LICENSE NOTICE /app/
RUN useradd --system --uid 10001 munshi && mkdir /data && chown munshi /data
ENV MUNSHI_DATA_DIR=/data PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER munshi
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=4)"]
CMD ["python", "-m", "munshi.server", "--host", "0.0.0.0"]
