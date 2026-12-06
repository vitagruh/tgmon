#!/usr/bin/env bash
# Проверка наблюдаемого сервера для бота tgmon (запускать НА ИСТОЧНИКЕ, от root).
#
#   sudo bash check-source.sh              # только проверки, ничего не меняет
#   sudo bash check-source.sh --emit       # + touch отслеживаемых auditd файлов
#   sudo bash check-source.sh --fail 6     # + 6 неудачных SSH-попыток с 127.0.0.1
#   sudo bash check-source.sh --login      # + временный пользователь и вход по ключу
#   sudo bash check-source.sh --all        # --emit --fail 6 --login
#
# Проверки повторяют команды monitor/runner.py: те же бинарники, sudo -n и пути.
# Скрипт ничего не удаляет и не меняет содержимое файлов; временный пользователь
# и ключи удаляются по завершении. Код возврата 1 — есть [FAIL].
set -uo pipefail

BOT_USER="${BOT_USER:-tgmon}"
SSH_PORT="${SSH_PORT:-22}"
FAILS=0
DO_EMIT=0
DO_LOGIN=0

OK=0
WARN=0
FAIL=0

usage() {
    sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

ok()   { printf '  [ OK ] %s\n' "$*"; OK=$((OK + 1)); }
warn() { printf '  [WARN] %s\n' "$*"; WARN=$((WARN + 1)); }
fail() { printf '  [FAIL] %s\n' "$*"; FAIL=$((FAIL + 1)); }
head1() { printf '\n== %s ==\n' "$*"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --emit)  DO_EMIT=1 ;;
        --login) DO_LOGIN=1 ;;
        --fail)  FAILS="${2:-0}"; shift ;;
        --port)  SSH_PORT="${2:-22}"; shift ;;
        --user)  BOT_USER="${2:-tgmon}"; shift ;;
        --all)   DO_EMIT=1; DO_LOGIN=1; [ "$FAILS" -gt 0 ] || FAILS=6 ;;
        -h|--help) usage; exit 0 ;;
        *) printf 'неизвестный аргумент: %s\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

[ "$(id -u)" -eq 0 ] || { echo "запускать от root: sudo bash $0" >&2; exit 2; }
case "$FAILS" in ''|*[!0-9]*) echo "--fail ожидает число" >&2; exit 2 ;; esac

TMP_DIR="$(mktemp -d)"
TEMP_USER=""
cleanup() {
    [ -n "$TEMP_USER" ] && userdel -r "$TEMP_USER" >/dev/null 2>&1 || true
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

as_bot() { runuser -u "$BOT_USER" -- "$@"; }

sshd_unit() {
    local unit
    for unit in ssh sshd; do
        if [ "$(systemctl show -p LoadState --value "$unit.service" 2>/dev/null)" = "loaded" ]; then
            printf '%s' "$unit"
            return 0
        fi
    done
    return 1
}

# --- 1. auditd и правила -----------------------------------------------------

head1 "auditd"
if command -v auditctl >/dev/null 2>&1; then
    ok "auditctl найден"
    if systemctl is-active --quiet auditd; then
        ok "auditd active"
    else
        fail "auditd не active: sudo systemctl enable --now auditd"
    fi
    RULES="$(auditctl -l 2>/dev/null || true)"
    for key in admin_keys sudoers sshd_config; do
        if printf '%s\n' "$RULES" | grep -Eq -- "-k $key|key=$key"; then
            ok "правило auditd -k $key загружено"
        else
            fail "нет правила auditd -k $key (перезагрузите правила add-admin.sh)"
        fi
    done
    if printf '%s\n' "$RULES" | grep -q "authorized_keys"; then
        ok "authorized_keys под наблюдением auditd"
    else
        warn "в правилах нет watch на authorized_keys — вход по ключу не увидим"
    fi
else
    fail "auditctl не найден: sudo apt-get install -y auditd"
fi

# --- 2. Учётная запись бота --------------------------------------------------

head1 "учётная запись $BOT_USER"
if id "$BOT_USER" >/dev/null 2>&1; then
    ok "пользователь существует"
    if id -nG "$BOT_USER" | tr ' ' '\n' | grep -qx adm; then
        ok "входит в группу adm (чтение auth.log)"
    else
        fail "нет в группе adm: sudo usermod -aG adm $BOT_USER"
    fi
    HOME_DIR="$(getent passwd "$BOT_USER" | cut -d: -f6)"
    SSH_DIR="$HOME_DIR/.ssh"
    AK="$SSH_DIR/authorized_keys"
    if [ -f "$AK" ]; then
        MODE="$(stat -c %a "$AK")"
        case "$MODE" in
            600|640) ok "authorized_keys режим $MODE" ;;
            *) fail "authorized_keys режим $MODE — sshd отвергнет (нужно 600 или 640)" ;;
        esac
        [ "$(stat -c %U "$AK")" = "$BOT_USER" ] \
            && ok "authorized_keys принадлежит $BOT_USER" \
            || warn "владелец authorized_keys: $(stat -c %U "$AK")"
        RESTRICT="$(grep -o 'from="[^"]*"' "$AK" 2>/dev/null | head -1)"
        if [ -n "$RESTRICT" ]; then
            ok "ключ ограничен по источнику: $RESTRICT"
        else
            warn "нет from=\"<IP бот-хоста>\" — ключ бота принимается с любого IP"
        fi
    else
        fail "нет $AK — бот не сможет подключиться"
    fi
    [ "$(stat -c %a "$SSH_DIR" 2>/dev/null)" = "700" ] \
        && ok ".ssh режим 700" \
        || warn ".ssh режим $(stat -c %a "$SSH_DIR" 2>/dev/null) (StrictModes ждёт 700)"
    HMODE="$(stat -c %a "$HOME_DIR" 2>/dev/null || echo '')"
    if [ -n "$HMODE" ] && [ $(( 0$HMODE & 022 )) -eq 0 ]; then
        ok "домашний каталог не writable для группы/других ($HMODE)"
    else
        warn "домашний каталог режим ${HMODE:-?}: StrictModes может отвергнуть authorized_keys"
    fi
else
    fail "пользователя нет: useradd --system --create-home $BOT_USER && usermod -aG adm $BOT_USER"
fi

# --- 3. sudoers и фактические команды бота -----------------------------------

head1 "sudo для $BOT_USER"
SUDO_FILE="$(grep -RlE "^[[:space:]]*${BOT_USER}[[:space:]]+ALL=" /etc/sudoers /etc/sudoers.d 2>/dev/null | head -1)"
if [ -n "$SUDO_FILE" ]; then
    ok "правило найдено: $SUDO_FILE"
    if visudo -cf "$SUDO_FILE" >/dev/null 2>&1; then
        ok "visudo -cf $SUDO_FILE"
    else
        fail "visudo -cf $SUDO_FILE не проходит"
    fi
    grep -q '/usr/bin/sudoreplay -l,' "$SUDO_FILE" && grep -q '/usr/bin/sudoreplay -l \*' "$SUDO_FILE" \
        && ok "разрешены обе формы sudoreplay -l (с аргументами и без)" \
        || warn "проверьте обе формы sudoreplay -l: bare-вызов без аргументов ломается без отдельной записи"
else
    fail "нет правила sudoers для $BOT_USER (/etc/sudoers.d/$BOT_USER)"
fi

if sudo -n -l -U "$BOT_USER" >"$TMP_DIR/sudo-l" 2>&1; then
    for cmd in /usr/sbin/ausearch /usr/bin/sudoreplay /usr/bin/journalctl; do
        grep -q -- "$cmd" "$TMP_DIR/sudo-l" \
            && ok "NOPASSWD виден: $cmd" \
            || fail "в sudo -l нет $cmd"
    done
else
    fail "sudo -n -l -U $BOT_USER не выполнился: $(head -1 "$TMP_DIR/sudo-l")"
fi

ausearch_ok() {  # $1 — команда ausearch целиком; rc=1 + "<no matches>" нормален
    local out
    out="$("$@" 2>&1 >/dev/null)"
    local rc=$?
    if [ $rc -eq 0 ] || printf '%s' "$out" | grep -q '<no matches>'; then
        return 0
    fi
    printf '%s' "$out" | head -1 >&2
    return 1
}

if ausearch_ok as_bot sudo -n /usr/sbin/ausearch -ts today -k admin_keys -i; then
    ok "as $BOT_USER: sudo -n ausearch -k admin_keys"
else
    fail "as $BOT_USER: ausearch -k admin_keys (см. вывод выше)"
fi
if ausearch_ok as_bot sudo -n /usr/sbin/ausearch -m CONFIG_CHANGE -ts today -i; then
    ok "as $BOT_USER: sudo -n ausearch -m CONFIG_CHANGE"
else
    fail "as $BOT_USER: ausearch -m CONFIG_CHANGE"
fi
if as_bot sudo -n /usr/bin/sudoreplay -l >"$TMP_DIR/sudoreplay" 2>&1; then
    ok "as $BOT_USER: sudo -n sudoreplay -l ($(grep -c '^' "$TMP_DIR/sudoreplay" 2>/dev/null || echo 0) строк)"
else
    fail "as $BOT_USER: sudoreplay -l: $(head -1 "$TMP_DIR/sudoreplay")"
fi

UNIT="$(sshd_unit || true)"
if [ -n "$UNIT" ]; then
    SINCE="@$(( $(date +%s) - 300 ))"
    if as_bot sudo -n /usr/bin/journalctl -u "$UNIT" -o json --since "$SINCE" --no-pager -n 2000 >/dev/null 2>&1; then
        ok "as $BOT_USER: sudo -n journalctl -u $UNIT"
    else
        fail "as $BOT_USER: journalctl -u $UNIT"
    fi
else
    fail "не найден юнит sshd (ssh.service/sshd.service)"
fi

# --- 4. Команды без sudo ------------------------------------------------------

head1 "команды без sudo (as $BOT_USER)"
[ "$(as_bot hostname 2>/dev/null)" != "" ] && ok "hostname" || fail "hostname"
as_bot df -P >/dev/null 2>&1 && ok "df -P" || fail "df -P"
as_bot free -m >/dev/null 2>&1 && ok "free -m" || fail "free -m"
as_bot who -u >/dev/null 2>&1 && ok "who -u" || warn "who -u: нужен доступ к /run/utmp (добавьте $BOT_USER в группу utmp)"
as_bot last -n 1 >/dev/null 2>&1 && ok "last -n 1" || warn "last: нужен доступ к /var/log/wtmp (группа utmp)"
as_bot systemctl --failed --plain --no-legend --no-pager >/dev/null 2>&1 \
    && ok "systemctl --failed" || fail "systemctl --failed"
as_bot systemctl show auditd -p ActiveEnterTimestamp --value >/dev/null 2>&1 \
    && ok "systemctl show auditd" || fail "systemctl show auditd"
as_bot uptime -p >/dev/null 2>&1 && ok "uptime -p" || fail "uptime -p"
as_bot uptime -s >/dev/null 2>&1 && ok "uptime -s" || fail "uptime -s"
as_bot nproc >/dev/null 2>&1 && ok "nproc" || fail "nproc"
as_bot cat /proc/loadavg >/dev/null 2>&1 && ok "cat /proc/loadavg" || fail "/proc/loadavg"
as_bot cat /proc/sys/kernel/random/boot_id >/dev/null 2>&1 \
    && ok "cat /proc/.../boot_id" || fail "/proc/.../boot_id"
as_bot sudo -n /usr/bin/journalctl -n 1 -o json --no-pager >/dev/null 2>&1 \
    && ok "as $BOT_USER: sudo -n journalctl -n 1" || fail "journalctl -n 1 (last entry)"
as_bot tail -n 1 /var/log/auth.log >/dev/null 2>&1 \
    && ok "tail /var/log/auth.log" \
    || warn "auth.log недоступен для $BOT_USER (группа adm; fallback нужен при недоступном journald)"

head1 "прочее"
if command -v fail2ban-client >/dev/null 2>&1; then
    warn "установлен fail2ban: тестовые провалы с 127.0.0.1 могут попасть в бан; проверьте jail sshd"
fi
TZ_NOW="$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null || echo '?')"
printf '  [INFO] таймзона сервера: %s (в боте TZ должен совпадать)\n' "$TZ_NOW"
if grep -Rqs 'log_output' /etc/sudoers /etc/sudoers.d/ 2>/dev/null; then
    printf '  [INFO] sudo I/O logging включён для: %s\n' \
        "$(grep -Rh 'log_output' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | sed 's/^[[:space:]]*//' | head -3 | tr '\n' ';')"
else
    warn "log_input/log_output не включён — sudoreplay -l не покажет сессии, алертов SUDO не будет"
fi

# --- 5. Генерация тестовых событий -------------------------------------------

if grep -Rqs 'log_output' /etc/sudoers /etc/sudoers.d/ 2>/dev/null; then
    printf '  [INFO] для теста SUDO войдите обычным админом и выполните: sudo id\n'
fi

if [ "$DO_EMIT" = 1 ]; then
    head1 "тест AUDIT (touch отслеживаемых файлов)"
    for f in "/home/$BOT_USER/.ssh/authorized_keys" /etc/sudoers /etc/ssh/sshd_config; do
        if [ -e "$f" ]; then
            touch "$f" && ok "touch $f"
        else
            warn "нет файла $f"
        fi
    done
    printf '  [INFO] ожидание: до 3 алертов AUDIT в течение ~20 с (POLL_INTERVAL)\n'
fi

if [ "$FAILS" -gt 0 ]; then
    head1 "тест SSH-ПРОВАЛЫ ($FAILS попыток)"
    ssh-keygen -q -t ed25519 -N '' -f "$TMP_DIR/probe" >/dev/null 2>&1
    probe_user="tgmon_probe_$$"
    for _ in $(seq 1 "$FAILS"); do
        ssh -i "$TMP_DIR/probe" -o IdentitiesOnly=yes -o BatchMode=yes \
            -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o ConnectTimeout=5 -p "$SSH_PORT" "$probe_user@127.0.0.1" true \
            >/dev/null 2>&1
    done
    sleep 2
    if [ -n "$UNIT" ]; then
        seen="$(journalctl -u "$UNIT" --since '2 min ago' --no-pager 2>/dev/null \
            | grep -cE "(Failed (password|publickey|none) .*invalid user $probe_user|Invalid user $probe_user )" || true)"
        if [ "${seen:-0}" -ge 1 ]; then
            ok "sshd записал $seen из $FAILS провалов в формате, который разбирает бот"
        else
            warn "sshd не записал ни 'Invalid user', ни 'Failed ... invalid user': проверьте LogLevel INFO и 127.0.0.1:$SSH_PORT"
        fi
    fi
    printf '  [INFO] ожидание: один SSH-ПРОВАЛЫ при >= FAIL_THRESHOLD (5) попыток за 10 мин\n'
fi

if [ "$DO_LOGIN" = 1 ]; then
    head1 "тест SSH-ВХОД (временный пользователь)"
    TEMP_USER="tgmonchk$RANDOM"
    if useradd -m -s /bin/sh "$TEMP_USER" >/dev/null 2>&1; then
        install -d -m 0700 -o "$TEMP_USER" -g "$TEMP_USER" "/home/$TEMP_USER/.ssh"
        ssh-keygen -q -t ed25519 -N '' -f "$TMP_DIR/login" >/dev/null 2>&1
        install -m 0600 -o "$TEMP_USER" -g "$TEMP_USER" \
            "$TMP_DIR/login.pub" "/home/$TEMP_USER/.ssh/authorized_keys"
        if ssh -i "$TMP_DIR/login" -o IdentitiesOnly=yes -o BatchMode=yes \
            -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o ConnectTimeout=5 -p "$SSH_PORT" "$TEMP_USER@127.0.0.1" hostname \
            >/dev/null 2>&1; then
            ok "вход по ключу выполнен: $TEMP_USER"
            sleep 1
            if [ -n "$UNIT" ] && journalctl -u "$UNIT" --since '2 min ago' --no-pager 2>/dev/null \
                | grep -q "Accepted publickey for $TEMP_USER "; then
                ok "sshd записал 'Accepted publickey' — бот увидит этот вход"
            else
                warn "в журнале нет 'Accepted publickey for $TEMP_USER' — проверьте LogLevel"
            fi
            printf '  [INFO] ожидание: SSH-ВХОД с пользователем %s в течение ~20 с\n' "$TEMP_USER"
            printf '  [INFO] пользователь будет удалён при завершении скрипта\n'
        else
            fail "не удалось войти как $TEMP_USER на 127.0.0.1:$SSH_PORT"
        fi
    else
        fail "useradd $TEMP_USER не выполнился"
    fi
fi

# --- Итог --------------------------------------------------------------------

head1 "итог"
printf '  OK: %d   WARN: %d   FAIL: %d\n' "$OK" "$WARN" "$FAIL"
if [ "$FAIL" -gt 0 ]; then
    printf '  Есть ошибки: бот не сможет опрашивать сервер или часть алертов не сработает.\n'
    exit 1
fi
if [ "$DO_EMIT" = 0 ] && [ "$FAILS" -eq 0 ] && [ "$DO_LOGIN" = 0 ]; then
    printf '  Проверки пройдены. Тестовые события не создавались.\n'
    printf '  Полный прогон: sudo bash %s --all\n' "$0"
else
    printf '  Проверки пройдены. Смотрите алерты в Telegram; журнал бота:\n'
    printf '  sudo journalctl -u server-bot --since "10 min ago" | grep -E "sshd: вход|sshd: агрегат|audit\\[|sudoio: сессия"\n'
fi
exit 0
