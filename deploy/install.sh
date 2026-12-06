#!/usr/bin/env bash
# Установка Telegram-бота мониторинга на BOT-хосте (не на наблюдаемом сервере).
# Идемпотентно: повторный запуск обновляет код и зависимости, не трогая секреты.
set -euo pipefail

APP_USER="tgbot"
APP_DIR="/opt/server-bot"
ENV_DIR="/etc/server-bot"
ENV_FILE="${ENV_DIR}/env"
SERVICE_SRC="deploy/server-bot.service"
SUDOERS_SRC="deploy/tgmon.sudoers"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

log() { printf '[install] %s\n' "$*"; }
die() { printf '[install] ОШИБКА: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "запускать от root"
[ -f "${REPO_DIR}/bot.py" ] || die "bot.py не найден рядом со скриптом (${REPO_DIR})"

log "пакеты: python3-venv, rsync"
apt-get update -y
DEBIAN_FRONTEND=noninteractive apt-get install -y python3-venv python3-pip rsync

if ! id -u "${APP_USER}" >/dev/null 2>&1; then
    log "создаю системного пользователя ${APP_USER}"
    useradd --system --home-dir "${APP_DIR}" --shell /usr/sbin/nologin "${APP_USER}"
fi

log "копирую код в ${APP_DIR} (кроме .venv, .env и состояния)"
mkdir -p "${APP_DIR}"
rsync -a --delete \
    --exclude '.venv' \
    --exclude '.env' \
    --exclude '__pycache__' \
    --exclude '*.pyc' \
    "${REPO_DIR}/" "${APP_DIR}/"

if [ ! -x "${APP_DIR}/.venv/bin/python" ]; then
    log "создаю venv"
    python3 -m venv "${APP_DIR}/.venv"
fi
log "устанавливаю зависимости"
"${APP_DIR}/.venv/bin/python" -m pip install --upgrade pip
"${APP_DIR}/.venv/bin/python" -m pip install -r "${APP_DIR}/requirements.txt"

log "каталог конфигурации ${ENV_DIR}"
mkdir -p "${ENV_DIR}"
chmod 0750 "${ENV_DIR}"

# env с токеном (ТЗ §6): 0600 и владелец root. EnvironmentFile читает systemd
# (PID1, root) до сброса привилегий, сервису User=tgbot доступ не нужен.
if [ ! -f "${ENV_FILE}" ]; then
    install -m 0600 "${APP_DIR}/.env.example" "${ENV_FILE}"
    log "создан ${ENV_FILE} из .env.example — ЗАПОЛНИТЕ токен и параметры"
fi
chown root:root "${ENV_FILE}"
chmod 0600 "${ENV_FILE}"

# Каталог проходим для сервиса, но собственные файлы — точечно:
# каталог root:tgbot 0750, ключ tgbot:tgbot 0600, known_hosts root:tgbot 0640.
chown root:"${APP_USER}" "${ENV_DIR}"
chmod 0750 "${ENV_DIR}"

# Ключ SSH читает сам сервис под User=tgbot, поэтому владелец — tgbot.
if [ ! -f "${ENV_DIR}/id_ed25519" ]; then
    log "ВНИМАНИЕ: положите приватный ключ в ${ENV_DIR}/id_ed25519 (chmod 0600, chown ${APP_USER}:${APP_USER})"
fi
[ -f "${ENV_DIR}/id_ed25519" ] && chown "${APP_USER}:${APP_USER}" "${ENV_DIR}/id_ed25519" || true
[ -f "${ENV_DIR}/id_ed25519" ] && chmod 0600 "${ENV_DIR}/id_ed25519" || true

# known_hosts для строгой проверки ключа наблюдаемого хоста.
KNOWN_HOSTS_FILE="${ENV_DIR}/known_hosts"
if [ ! -f "${KNOWN_HOSTS_FILE}" ]; then
    install -m 0640 /dev/null "${KNOWN_HOSTS_FILE}"
    log "создан пустой ${KNOWN_HOSTS_FILE}"
fi
chown root:"${APP_USER}" "${KNOWN_HOSTS_FILE}"
chmod 0640 "${KNOWN_HOSTS_FILE}"
if [ ! -s "${KNOWN_HOSTS_FILE}" ]; then
    log "ВНИМАНИЕ: добавьте ключ хоста: ssh-keyscan -p <MON_SSH_PORT> <MON_HOST> >> ${KNOWN_HOSTS_FILE}"
    log "           затем сверьте отпечаток с выводом на самом сервере: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
fi

chown -R root:root "${APP_DIR}"
chown -R "${APP_USER}":"${APP_USER}" "${APP_DIR}/.venv"

log "устанавливаю systemd-юнит"
install -m 0644 "${APP_DIR}/${SERVICE_SRC}" /etc/systemd/system/server-bot.service
systemctl daemon-reload
systemctl enable server-bot.service

# --- Действия на НАБЛЮДАЕМОМ сервере (выполнить вручную, root) --------------
# 1) useradd --system --create-home tgmon && usermod -aG adm tgmon
# 2) В /home/tgmon/.ssh/authorized_keys — публичный ключ бот-хоста с ограничениями:
#    from="<IP BOT-ХОСТА>",no-agent-forwarding,no-port-forwarding,no-X11-forwarding ssh-ed25519 AAAA...
# 3) install -m 0440 deploy/tgmon.sudoers /etc/sudoers.d/tgmon
#    visudo -cf /etc/sudoers.d/tgmon
# 4) Убедиться, что правила auditd из add-admin.sh загружены: auditctl -l
#    (ключи admin_keys, sudoers, sshd_config)
# ---------------------------------------------------------------------------

log "готово. Заполните ${ENV_FILE}, затем: systemctl start server-bot"
log "sudoers для наблюдаемого сервера: ${SUDOERS_SRC} (ставится на нём, не здесь)"
log "самопроверка источника: deploy/check-source.sh (запускать на наблюдаемом сервере, root)"
