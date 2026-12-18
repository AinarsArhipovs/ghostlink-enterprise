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
  CMD python -c "import socket; s=socket.create_connection(('127.0.0.1', 8889), 2); s.close()" || exit 1

CMD ["python", "-u", "/app/ghostlink_enterprise.py"]
