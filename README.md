# tgmon — Telegram-бот мониторинга сервера

Read-only наблюдатель за одним Linux-сервером (Ubuntu 22.04/24.04) через SSH.
Бот работает на отдельном хосте, раз в несколько секунд забирает журналы и метрики
и присылает алерты в Telegram. На наблюдаемом сервере ничего не меняет и не
выполняет произвольных команд.

Стек: Python 3.11–3.12, [aiogram 3](https://docs.aiogram.dev/), `asyncssh`,
`sqlite3` из стандартной библиотеки, `python-dotenv`.

## Возможности

Алерты (единый формат `[хост] [YYYY-MM-DD HH:MM:SS] [тип] описание`):

| Тип | Событие |
|---|---|
| `SSH-ВХОД` | успешный вход: пользователь, IP, метод, отпечаток ключа |
| `SSH-ПРОВАЛЫ` | агрегированные неудачные попытки с одного IP за скользящее окно |
| `AUDIT` / `AUDIT CRITICAL` | изменения по ключам auditd (`admin_keys`, `sudoers`, `sshd_config`), `CONFIG_CHANGE` |
| `SUDO` / `SUDO ROOT-SHELL` | новые sudo-сессии; интерактивный root-shell отдельным типом |
| `ДИСК` | заполнение реальных файловых систем выше порога (без snap/overlay/tmpfs) |
| `ПАМЯТЬ` | занятая память выше порога |
| `НАГРУЗКА` | load average выше множителя от числа ядер, устойчиво |
| `СЕРВИСЫ` | упавший systemd-юнит и его восстановление |
| `ПЕРЕЗАГРУЗКА` | смена `boot_id` |
| `МОНИТОРИНГ ОСЛЕП` | SSH недоступен N циклов, auditd неактивен, journald молчит, auditd перезапускался |
| `МОНИТОРИНГ` | восстановление после слепой зоны |

Ежедневный отчёт: uptime, load, топ дисков, память, входы за сутки, sudo-сессии,
упавшие юниты.

Команды (только личный чат владельца):

```
/status          состояние сервера (hostname, uptime, load, диски, юниты, auditd)
/who             активные сессии
/last [n]        последние входы, n = 1..100 (по умолчанию 10)
/sudo [user]     последние sudo-сессии (время, пользователь, команда, TSID)
/audit [key]     события auditd по ключу за сегодня
/disk            заполнение файловых систем
/help            справка
```

## Структура

```
bot.py               entrypoint, aiogram, фильтры доступа, команды
config.py            загрузка и валидация env, маскирование секретов в логах
notify.py            формат алертов, HTML-escape, троттлинг, обработка 429
storage.py           SQLite: чекпойнты, дедупликация, состояние, retention
monitor/
  sshd.py            journalctl -u ssh (JSON) + fallback /var/log/auth.log
  audit.py           ausearch по ключам, CONFIG_CHANGE, дедуп по serial
  sudoio.py          sudoreplay -l: новые sudo-сессии
  resources.py       df/free/load/failed/boot_id, суточный отчёт
  blindspots.py      недоступность SSH, простой auditd/journald
  runner.py          единственная точка SSH: фиксированный argv-whitelist
deploy/
  install.sh         установка на bot-хост (идемпотентно)
  check-source.sh    самопроверка наблюдаемого сервера + тестовые события
  server-bot.service systemd-юнит с изоляцией
  tgmon.sudoers      правила sudo для наблюдаемого сервера
tests/               pytest: 302 теста
```

## Требования

**Bot-хост:** Linux с systemd, Python 3.11+ (aiogram 3.34 требует `>=3.11`;
в ТЗ допускался 3.10 — под него pip подтянет более старую ветку aiogram, она
не тестировалась), исходящий доступ к `api.telegram.org` и к SSH наблюдаемого
сервера.

**Наблюдаемый сервер:** Ubuntu 22.04/24.04, `openssh-server`, `auditd` с
правилами из `add-admin.sh` (ключи `admin_keys`, `sudoers`, `sshd_config`),
`sudo` с `log_output` (иначе `sudoreplay -l` пуст), `util-linux` (`last`, `who`).

Пользователю `tgmon` на наблюдаемом сервере нужны: группа `adm` (чтение
journald и `/var/log/auth.log`) и три read-only команды через sudo —
`ausearch`, `sudoreplay -l`, `journalctl`. Больше ничего.

## Установка

### 1. Bot-хост

```bash
sudo git clone https://github.com/vitagruh/tgmon /root/tgmon && cd /root/tgmon
sudo bash deploy/install.sh
```

Скрипт создаёт пользователя `tgbot`, каталог `/opt/server-bot` с venv,
`/etc/server-bot/env` (0600, `root:root`), ставит юнит и включает автозапуск.
Секреты он не перезаписывает при повторном запуске.

Затем:

```bash
sudo nano /etc/server-bot/env          # токен, allowlist, адрес сервера
sudo install -m 0600 -o tgbot -g tgbot <ключ> /etc/server-bot/id_ed25519
sudo sh -c 'ssh-keyscan -p 22 <сервер> >> /etc/server-bot/known_hosts'
# сверить отпечаток с выводом на самом сервере:
#   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
sudo systemctl start server-bot
journalctl -u server-bot -f
```

`known_hosts` обязателен и должен быть непустым: проверка ключа хоста строгая,
а при `ProtectHome=yes` домашний каталог сервису недоступен, поэтому путь
задаётся абсолютным.

### 2. Наблюдаемый сервер

```bash
sudo useradd --system --create-home tgmon
sudo usermod -aG adm tgmon
sudo -u tgmon mkdir -p ~tgmon/.ssh && sudo chmod 700 ~tgmon/.ssh
# в /home/tgmon/.ssh/authorized_keys — публичный ключ bot-хоста с ограничениями:
#   from="<IP bot-хоста>",no-agent-forwarding,no-port-forwarding,no-X11-forwarding ssh-ed25519 AAAA...
sudo install -m 0440 deploy/tgmon.sudoers /etc/sudoers.d/tgmon
sudo visudo -cf /etc/sudoers.d/tgmon
sudo auditctl -l        # правила admin_keys/sudoers/sshd_config должны быть загружены
```

### Проверка источника

На наблюдаемом сервере (root) есть самопроверка, повторяющая команды бота:

```bash
sudo bash deploy/check-source.sh          # только проверки, ничего не меняет
sudo bash deploy/check-source.sh --emit   # + touch файлов под auditd
sudo bash deploy/check-source.sh --fail 6 # + 6 неудачных SSH-попыток
sudo bash deploy/check-source.sh --all    # всё перечисленное включая тестовый вход
```

Скрипт проверяет auditd и ключи правил, права `authorized_keys`, sudoers и
реальные вызовы `sudo -n ausearch/sudoreplay/journalctl` от `tgmon`,
доступность journald/`auth.log`/`last`/`who`, печатает таймзону и
пользователей с sudo I/O logging. `--all` создаёт безопасные тестовые
события, а временного пользователя и ключи удаляет за собой. Код возврата
1 — есть `[FAIL]`.

## Конфигурация

Все параметры — в `/etc/server-bot/env`; шаблон с комментариями — `.env.example`.

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `TELEGRAM_BOT_TOKEN` | — | токен бота (единственное место хранения) |
| `TELEGRAM_ALLOWED_IDS` | — | числовые ID владельцев через запятую |
| `MON_HOST` | — | адрес наблюдаемого сервера |
| `MON_SSH_PORT` | `22` | порт SSH |
| `MON_SSH_USER` | `tgmon` | пользователь SSH на сервере |
| `MON_SSH_KEY` | — | путь к приватному ключу |
| `MON_SSH_KNOWN_HOSTS` | — | абсолютный путь к known_hosts |
| `MON_SSH_UNIT` | `auto` | `auto` / `ssh` / `sshd` — юнит journald |
| `SSH_IGNORE_USERS` | = `MON_SSH_USER` | чьи успешные SSH-входы не алертятся (через запятую); провалы алертятся всегда |
| `POLL_INTERVAL` | `20` | период опроса журналов и sudo, с |
| `RESOURCE_INTERVAL` | `300` | период опроса ресурсов, с |
| `DISK_WARN` / `DISK_CRIT` | `80` / `90` | пороги заполнения, % |
| `MEM_CRIT` | `90` | порог занятой памяти, % |
| `FAIL_WINDOW_MIN` / `FAIL_THRESHOLD` | `10` / `5` | окно и порог агрегации SSH-провалов |
| `SSH_FAIL_CYCLES` | `3` | циклов недоступности до «МОНИТОРИНГ ОСЛЕП» |
| `LOG_SILENCE_MIN` | `15` | тишина journald, мин |
| `LOAD_MULTIPLIER` / `LOAD_SUSTAIN_MIN` | `2.0` / `10` | порог load и выдержка |
| `COMMAND_TIMEOUT` / `CONNECT_TIMEOUT` | `4` / `5` | таймауты SSH, с |
| `AUDIT_TIMEOUT` | `30` | таймаут `ausearch` (журнал auditd читается дольше быстрых команд); при истечении процесс убивается |
| `RETENTION_DAYS` | `90` | хранение отправленных событий |
| `DAILY_REPORT_AT` | `09:00` | время суточного отчёта |
| `TZ` | `UTC` (в примере `Europe/Moscow`) | зона сервера: алерты, отчёт, разбор `ausearch -i` |
| `DB_PATH` | обязательна (`/var/lib/server-bot/state.db`) | SQLite; каталог создаёт `StateDirectory` |
| `AUDIT_KEYS` | `admin_keys,sudoers,sshd_config` | ключи auditd для мониторинга |

## Безопасность

- Бот не выполняет произвольных команд: `monitor/runner.py` — единственная точка
  SSH, все вызовы идут по фиксированному argv-whitelist с валидацией параметров
  (`n`, ключ auditd, unit, время); неизвестное — `InvalidCommand`. SSH exec всегда
  передаёт одну строку, которую sshd выполняет через shell пользователя, поэтому
  argv экранируется `shlex.join` — аргументы не интерпретируются как код.
- Доступ в Telegram: числовой allowlist + только личные чаты. Незнакомец не
  получает ответа, событие пишется в лог. Ответы команд адресуются в чат
  запроса; алерты рассылаются всем ID из allowlist.
- Токен и путь к ключу маскируются в логах; `.env` в репозиторий не попадает.
- `SSH_IGNORE_USERS` (по умолчанию `MON_SSH_USER`) скрывает успешные входы
  служебного аккаунта бота — иначе каждый полл давал бы «SSH-ВХОД». Это
  осознанный компромисс: вход под этим аккаунтом не уведомляется, поэтому
  держите его key-only и с `from=` в `authorized_keys`. Неудачные попытки
  для этих пользователей по-прежнему алертятся; в счётчик «SSH-входов за сутки»
  и в алерты такие входы не попадают.
- Провалы входа считаются и по `Failed password|publickey|none`, и по строке
  `Invalid user … from … port …` — sshd с отключённым паролем пишет только её.
  Для одной попытки эти две строки не задваивают счётчик.
- Наблюдаемый сервер не изменяется: разрешены только `ausearch`,
  `sudoreplay -l`, `journalctl` (read-only).
- systemd-юнит: `User=tgbot`, `NoNewPrivileges`, `ProtectSystem=strict`,
  `ProtectHome`, `PrivateTmp/Devices`, `ReadOnlyPaths`, `StateDirectory`.
- Учтите: sudoers-правила из ТЗ используют wildcard (`ausearch *`,
  `journalctl *`, `sudoreplay -l *`). `journalctl *` технически позволяет
  обслуживание/уничтожение журналов от root — при желании сузьте правила до
  фактически используемых аргументов.

## Тесты

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest -q tests
```

Покрыты парсеры journald/`auth.log`/`ausearch -i`/`sudoreplay -l`/`df`/`free`,
whitelist argv и отказ на инъекции, дедупликация и чекпойнты, скользящее окно
SSH-провалов, адресные ответы, обработка 429 и троттлинг, статические проверки
`install.sh` и юнита. Текущий результат: **302 passed** (в том числе при
`TZ=UTC`).

## Ограничения

- Реальный E2E на живом Ubuntu и Telegram API не входит в репозиторий:
  проверки — юнит/статические. `deploy/install.sh` не исполнялся в CI.
- `ausearch -i` печатает время в локали сервера; парсер поддерживает
  `MM/DD/YY[YY] HH:MM:SS[.mmm]`. При нестандартном `LC_TIME` (например
  `DD.MM.YYYY`) записи будут пропускаться — проверьте на хосте.
- `ausearch` возвращает `rc=1` и при «нет событий», и при ошибке разбора.
  Бот различает их по stderr (`<no matches>`), остальное пишет WARNING;
  отдельного алерта на ошибку аудита нет (есть blindspot по `is-active`).
- Периодический опрос использует `-ts today|yesterday|this-week` от чекпойнта:
  без абсолютной даты, чтобы не зависеть от локали. Если бот не работал дольше
  недели, окно уже полного.
- Дедупликация auditd — по `serial` (как в ТЗ), без `boot_id`: теоретически
  возможно схлопывание после перезагрузки при совпадении serial.
- Python 3.10 не проверялся: актуальный aiogram требует 3.11+.

## Диагностика

- Логи: `journalctl -u server-bot -f` — токен в них заменён на `***`.
- «НЕ ВИЖУ СЕРВЕР» в ответе на команду — нет SSH; проверьте ключ,
  `known_hosts`, `from=` в `authorized_keys`, доступ `tgmon` к sudo-командам.
- Нет алертов по auditd — проверьте `sudo -u tgmon sudo -n ausearch -ts today -k admin_keys -i`
  и `systemctl is-active auditd` на сервере.
