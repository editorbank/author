FROM python:3.11-slim AS builder
WORKDIR /build
COPY requirements.txt ./
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# Runtime stage: replace with Astra Linux 1.8.6+ image available in your registry.
# Example:
# FROM registry.example.local/astra/linux:1.8.6
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TMPDIR=/tmp \
    HOME=/tmp
WORKDIR /app
RUN useradd -u 10001 -r -s /usr/sbin/nologin appuser && mkdir -p /tmp && chmod 1777 /tmp
COPY --from=builder /install /usr/local
COPY app ./app
EXPOSE 8080
USER 10001:10001
ENTRYPOINT ["python", "-m", "app.main"]
