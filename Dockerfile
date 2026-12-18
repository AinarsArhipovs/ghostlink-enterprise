FROM public.ecr.aws/docker/library/python:3.12-alpine

WORKDIR /app

RUN pip install --no-cache-dir cryptography

RUN addgroup -S -g 1000 ghostlink && adduser -S -u 1000 ghostlink -G ghostlink \
    && mkdir -p /data && chown -R ghostlink:ghostlink /data

COPY ghostlink_enterprise.py /app/ghostlink_enterprise.py

USER ghostlink

ENV GHOSTLINK_DB_PATH="/data/ghostlink_enterprise.db.enc"
ENV GHOSTLINK_PROXY_PORT=8888
ENV GHOSTLINK_DASHBOARD_PORT=8889

EXPOSE 8888 8889 8890 8891

HEALTHCHECK --interval=30s --timeout=3s \
  CMD wget --no-check-certificate -qO- https://localhost:8889/healthz || exit 1

CMD ["python", "-u", "/app/ghostlink_enterprise.py"]
