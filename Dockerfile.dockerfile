FROM python:3.12-alpine

WORKDIR /app

# Create non-root user and persistent data volume for SQLite audit history
RUN addgroup -S ghostlink && adduser -S ghostlink -G ghostlink \
    && mkdir -p /data && chown -R ghostlink:ghostlink /data

COPY ghostlink_enterprise.py /app/ghostlink_enterprise.py

USER ghostlink

ENV GHOSTLINK_DB_PATH="/data/ghostlink_enterprise.db"
ENV GHOSTLINK_PROXY_PORT=8888
ENV GHOSTLINK_DASHBOARD_PORT=8889

EXPOSE 8888 8889

HEALTHCHECK --interval=30s --timeout=3s \
  CMD wget -qO- http://localhost:8889/healthz || exit 1

CMD ["python", "-u", "/app/ghostlink_enterprise.py"]
