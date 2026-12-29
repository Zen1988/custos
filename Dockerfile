FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY web ./web
COPY docs ./docs
COPY scripts ./scripts
RUN pip install --no-cache-dir '.[postgres,console]' \
    && useradd --system --uid 10001 --home /app --shell /usr/sbin/nologin custos \
    && chown -R custos:custos /app
USER 10001:10001
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app
EXPOSE 8080
CMD ["uvicorn", "custos.console_gateway:create_gateway", "--factory", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers", "--forwarded-allow-ips=*", "--no-access-log"]
