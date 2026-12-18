# Образ на базе Astra Linux 1.8.x (ТЗ п. 10).
# Базовый образ задаётся ARG, чтобы имя реестра легко заменить на внутреннее.
ARG FROM_IMAGE=registry.astralinux.ru/astra/ubi18:1.8.6
ARG SERVICE_PORT=8080
ARG SERVICE_VERSION=0.0.0
ARG SERVICE_NAME=unname

FROM ${FROM_IMAGE}

ARG SERVICE_PORT
ARG SERVICE_VERSION
ARG SERVICE_NAME

# Python и pip из штатного репозитория Astra; устанавливаются до смены пользователя
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-pip ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app/${SERVICE_NAME}-${SERVICE_VERSION}

COPY requirements.txt ./
# --no-cache-dir и флаги pip: ничего не пишем в кэш, всё остаётся в слоях образа
RUN python3 -m pip install --no-cache-dir --break-system-packages -r requirements.txt \
    || python3 -m pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/

# Требования п. 10:
#  - произвольный непривилегированный UID/GID (runAsNonRoot / docker run --user);
#  - порт непривилегированный (8080);
#  - записи файлов только в /tmp (TMPDIR/HOME);
#  - запись байткода отключена;
#  - корневая ФС монтируется только на чтение (read_only: true) — исполняемому
#    процессу запись вне /tmp не требуется.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TMPDIR=/tmp \
    HOME=/tmp

ARG SERVICE_PORT
EXPOSE ${SERVICE_PORT}

# Дефолтный непривилегированный пользователь; оркестратор может переопределить --user
#USER 65532:65532

CMD ["python3", "-m", "app.main"]
