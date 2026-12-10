#!/usr/bin/env bash
set +x
set -Eeuo pipefail
umask 077

readonly source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
readonly app_dir=/opt/bh22
readonly config_dir=/etc/bh22
readonly main_config=$config_dir/main.json
readonly token_file=$config_dir/telegram-token
readonly panel_db_dir=/var/lib/bh22/panel
readonly panel_log_dir=/var/log/bh22-panel
readonly webroot=/var/www/bh22-acme
readonly panel_unit=bh22-panel.service
readonly panel_unit_file=/etc/systemd/system/$panel_unit
readonly nginx_site=/etc/nginx/sites-available/bh22.conf
readonly nginx_link=/etc/nginx/sites-enabled/bh22.conf
readonly panel_port=29053
readonly sub_port=29096

# shellcheck source=lib/artifacts.sh
source "$source_dir/lib/artifacts.sh"

say() { printf '%s\n' "$*"; }
die() { printf '%s\n' "$*" >&2; exit 1; }

check_platform() {
    [[ $EUID == 0 ]] || die 'Запустите установщик командой sudo bash install-main.sh.'
    [[ -t 0 ]] || die 'Откройте терминал для интерактивной настройки BH22.'
    [[ -f /etc/os-release && -d /run/systemd/system ]] || die 'Требуется Linux с запущенным systemd.'
    # shellcheck source=/etc/os-release
    source /etc/os-release
    local major=${VERSION_ID%%.*}
    [[ $major =~ ^[0-9]+$ ]] || die 'Не удалось определить версию операционной системы.'
    case "$ID" in
        debian) (( 10#$major >= 12 )) || die 'Требуется Debian 12 или новее.' ;;
        ubuntu) (( 10#$major >= 22 )) || die 'Требуется Ubuntu 22.04 или новее.' ;;
        *) die 'Поддерживаются Debian и Ubuntu.' ;;
    esac
    bh22_arch >/dev/null
}

valid_domain() {
    local LC_ALL=C
    local pattern='^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
    (( ${#1} <= 253 )) && [[ $1 =~ $pattern && ${1##*.} =~ [a-z] ]]
}

check_port() {
    local port=$1 allowed_process=${2:-} listeners line
    listeners=$(ss -H -ltnp "sport = :$port")
    [[ -z $listeners ]] && return
    while IFS= read -r line; do
        if [[ -z $allowed_process || $line != *"$allowed_process"* ]]; then
            die "Порт $port уже занят. Освободите его перед установкой BH22."
        fi
    done <<< "$listeners"
}

check_ports() {
    local nginx_process='' panel_process='' panel_pid
    if [[ -f $config_dir/.main-install ]]; then
        nginx_process='users:(("nginx",pid='
        if systemctl is-active --quiet "$panel_unit"; then
            panel_pid=$(systemctl show "$panel_unit" --property=MainPID --value)
            [[ $panel_pid =~ ^[1-9][0-9]*$ ]] && panel_process="\"x-ui\",pid=$panel_pid,"
        fi
    fi
    check_port 80 "$nginx_process"
    check_port 443 "$nginx_process"
    check_port "$panel_port" "$panel_process"
    check_port "$sub_port" "$panel_process"
}

read_settings() {
    local admin_id token token_tmp
    if [[ ! -s $token_file ]]; then
        IFS= read -rs -p 'Токен Telegram-бота (ввод скрыт): ' token
        printf '\n'
        [[ $token =~ ^[0-9]+:[A-Za-z0-9_-]{24,}$ ]] || die 'Проверьте формат токена BotFather.'
        token_tmp=$(mktemp "$config_dir/.telegram-token.XXXXXXXX")
        printf '%s\n' "$token" > "$token_tmp"
        unset token
        mv -T -- "$token_tmp" "$token_file"
    fi
    if [[ ! -f $main_config ]]; then
        IFS= read -r -p 'Числовой Telegram ID администратора: ' admin_id
        [[ $admin_id =~ ^[1-9][0-9]{0,15}$ ]] || die 'Нужен положительный числовой Telegram ID.'
        (( 10#$admin_id < 4503599627370496 )) || die 'Числовой Telegram ID выходит за пределы диапазона.'
    fi
    if [[ -f $main_config ]]; then
        domain=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["domain"])' "$main_config")
        valid_domain "$domain" || die 'Некорректный домен в /etc/bh22/main.json.'
        say "Продолжаем настройку домена $domain."
    else
        IFS= read -r -p 'Существующий домен подписок (без https://): ' domain
        domain=${domain,,}
        valid_domain "$domain" || die 'Укажите полное доменное имя, например sub.example.org.'
    fi
    getent ahosts "$domain" >/dev/null || die 'Домен не разрешается в IP-адрес. Проверьте записи A и AAAA.'

    if [[ ! -f $main_config ]]; then
        python3 - "$main_config" "$domain" "$admin_id" "$panel_port" <<'PY'
import json
import os
import secrets
import sys
import tempfile

path, domain, admin_id, port = sys.argv[1:]
config = {
    "domain": domain,
    "panel_url": f"http://127.0.0.1:{port}/{secrets.token_hex(12)}/",
    "panel_username": "bh22-" + secrets.token_hex(5),
    "panel_password": secrets.token_urlsafe(32),
    "subscription_url": f"https://{domain}/sub/",
    "admin_id": int(admin_id),
}
with tempfile.NamedTemporaryFile(mode="w", dir=os.path.dirname(path), delete=False) as handle:
    json.dump(config, handle, indent=2)
    handle.write("\n")
os.replace(handle.name, path)
PY
    fi

    chmod 0600 "$main_config" "$token_file"
}

install_program() {
    local staged=$work_dir/program
    if [[ -e $app_dir || -L $app_dir ]]; then
        [[ -d $app_dir && ! -L $app_dir && -x $app_dir/bin/bh22 \
            && -x $app_dir/panel/x-ui && -x $app_dir/bin/tailcat && -x $app_dir/bin/xray ]] \
            || die "Каталог $app_dir уже существует и не содержит полной установки BH22."
        return
    fi

    say 'Загружаем 3X-UI v3.12.0, Tailcat v0.8.0 и Xray v26.11.9. Проверяем SHA-256.'
    install -d -m 0755 "$staged"
    git -c "safe.directory=$source_dir" -C "$source_dir" archive --format=tar HEAD \
        | tar --extract --file - --directory "$staged" --no-same-owner
    [[ -f $staged/bin/bh22 ]] || die 'В текущем коммите отсутствует команда bin/bh22.'
    chmod 0755 "$staged/bin/bh22"
    bh22_install_tailcat "$staged/bin/tailcat"
    bh22_install_xray "$staged/bin/xray"
    bh22_extract_panel "$work_dir"
    mv -T -- "$work_dir/x-ui" "$staged/panel"
    mv -T -- "$staged" "$app_dir"
}

configure_panel() {
    local panel_url
    if ! systemctl is-active --quiet "$panel_unit"; then
        if [[ ! -e $panel_unit_file ]]; then
            install -m 0644 /dev/stdin "$panel_unit_file" <<UNIT
[Unit]
Description=BH22 3X-UI panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$app_dir/panel
Environment=XUI_DB_TYPE=sqlite
Environment=XUI_DB_FOLDER=$panel_db_dir
Environment=XUI_BIN_FOLDER=$app_dir/panel/bin
Environment=XUI_LOG_FOLDER=$panel_log_dir
ExecStart=$app_dir/panel/x-ui
Restart=on-failure
RestartSec=3
KillMode=mixed
UMask=0077
NoNewPrivileges=yes
ProtectSystem=full
ProtectKernelLogs=yes

[Install]
WantedBy=multi-user.target
UNIT
        fi

        # The pinned binary migrates its own database before the first web start.
        # Insert a bcrypt credential first so the panel never logs a generated password.
        (
            cd -- "$app_dir/panel"
            XUI_DB_TYPE=sqlite XUI_DB_FOLDER=$panel_db_dir XUI_BIN_FOLDER=$app_dir/panel/bin \
                ./x-ui setting -port "$panel_port" -listenIP 127.0.0.1 >/dev/null
        )
        python3 - "$main_config" "$panel_db_dir/x-ui.db" "$panel_port" "$sub_port" "$app_dir/web/subpage" <<'PY'
import json
import sqlite3
import sys
from urllib.parse import urlsplit

import bcrypt

config_file, db_file, panel_port, sub_port, sub_theme_dir = sys.argv[1:]
with open(config_file) as handle:
    config = json.load(handle)

settings = {
    "webListen": "127.0.0.1",
    "webPort": panel_port,
    "webBasePath": urlsplit(config["panel_url"]).path,
    "subEnable": "true",
    "subListen": "127.0.0.1",
    "subPort": sub_port,
    "subPath": "/sub/",
    "subURI": config["subscription_url"],
    "subThemeDir": sub_theme_dir,
}
with sqlite3.connect(f"file:{db_file}?mode=rw", uri=True) as db:
    user = db.execute("SELECT id, username, password FROM users ORDER BY id LIMIT 1").fetchone()
    username = config["panel_username"]
    password = config["panel_password"].encode()
    if user is None:
        hashed = bcrypt.hashpw(password, bcrypt.gensalt()).decode()
        db.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, hashed))
    elif user[1] != username or not bcrypt.checkpw(password, user[2].encode()):
        raise SystemExit("Учётные данные в базе 3X-UI отличаются от конфигурации BH22.")
    for key, value in settings.items():
        updated = db.execute("UPDATE settings SET value = ? WHERE key = ?", (value, key))
        if not updated.rowcount:
            db.execute("INSERT INTO settings (key, value) VALUES (?, ?)", (key, value))
PY
        systemctl daemon-reload
        systemctl enable --now "$panel_unit"
    fi

    panel_url=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["panel_url"])' "$main_config")
    local attempt
    for attempt in {1..30}; do
        if curl --fail --silent --noproxy '*' --max-time 2 --output /dev/null "$panel_url" \
            && [[ $(ss -H -ltn "sport = :$panel_port" | awk '{print $4}') == "127.0.0.1:$panel_port" ]] \
            && [[ $(ss -H -ltn "sport = :$sub_port" | awk '{print $4}') == "127.0.0.1:$sub_port" ]]; then
            return
        fi
        sleep 1
    done
    die '3X-UI не подняла локальные порты панели и подписок. Проверьте journalctl -u bh22-panel.'
}

configure_nginx() {
    local tls=$1 pem=/etc/letsencrypt/live/$domain staged=$work_dir/nginx.conf
    cat > "$staged" <<NGINX
server {
    listen 80;
    listen [::]:80;
    server_name $domain;

    location ^~ /.well-known/acme-challenge/ {
        root $webroot;
        try_files \$uri =404;
    }

    location / { return 301 https://$domain\$request_uri; }
}
NGINX

    if [[ $tls == yes ]]; then
        cat >> "$staged" <<NGINX
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name $domain;
    ssl_certificate $pem/fullchain.pem;
    ssl_certificate_key $pem/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    if (\$host != $domain) { return 421; }

    location ^~ /sub/ {
        access_log off;
        proxy_pass http://127.0.0.1:$sub_port;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }

    include $config_dir/nginx-routes/*.conf;
    location / { return 404; }
}
NGINX
    fi

    if [[ -e $nginx_site ]]; then
        cp -p -- "$nginx_site" "$work_dir/nginx.previous"
    fi
    install -m 0644 "$staged" "$nginx_site"
    ln -sfn -- "$nginx_site" "$nginx_link"
    if ! nginx -t; then
        if [[ -e $work_dir/nginx.previous ]]; then
            install -m 0644 "$work_dir/nginx.previous" "$nginx_site"
        else
            rm -f -- "$nginx_link" "$nginx_site"
        fi
        die 'Проверка конфигурации nginx завершилась ошибкой.'
    fi
    rm -f -- "$work_dir/nginx.previous"
    systemctl enable nginx.service
    if systemctl is-active --quiet nginx.service; then
        systemctl reload nginx.service
    else
        systemctl start nginx.service
    fi
}

setup_public_https() {
    local pem=/etc/letsencrypt/live/$domain
    install -d -m 0755 "$webroot" "$webroot/.well-known" "$webroot/.well-known/acme-challenge"
    if [[ ! -s $pem/fullchain.pem || ! -s $pem/privkey.pem ]] || ! openssl x509 -in "$pem/fullchain.pem" -noout -checkend 0 >/dev/null 2>&1; then
        say 'Получаем сертификат HTTPS через Let’s Encrypt.'
        configure_nginx no
        certbot certonly --webroot --webroot-path "$webroot" --cert-name "$domain" \
            --domains "$domain" --non-interactive --agree-tos --register-unsafely-without-email
    fi
    configure_nginx yes
    install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy
    install -m 0755 /dev/stdin /etc/letsencrypt/renewal-hooks/deploy/bh22-nginx <<HOOK
#!/bin/sh
case " \${RENEWED_DOMAINS:-} " in
    *" $domain "*) systemctl reload nginx.service ;;
esac
HOOK
    systemctl enable --now certbot.timer
    local status
    status=$(curl --http2 --silent --show-error --noproxy '*' --max-time 10 --output /dev/null --write-out '%{http_code} %{http_version}' \
        --resolve "$domain:443:127.0.0.1" "https://$domain/")
    [[ $status == "404 2" ]] || die 'Проверка публичного HTTPS с HTTP/2 не прошла.'
    say 'HTTPS: сертификат Let’s Encrypt установлен, HTTP/2 и автопродление включены.'
}

main() {
    check_platform
    command -v git >/dev/null || die 'Запустите установку из локального клона Git.'
    local checkout_status
    checkout_status=$(git -c "safe.directory=$source_dir" -C "$source_dir" status --porcelain) \
        || die 'Запустите установку из локального клона Git.'
    [[ -z $checkout_status ]] || die 'Перед установкой используйте чистую копию репозитория.'
    exec 9>/run/lock/bh22-main-install.lock
    flock -n 9 || die 'Установка BH22 уже выполняется.'
    trap 'printf "Ошибка установки на строке %d. Повторите запуск после устранения причины.\n" "$LINENO" >&2' ERR

    if ! command -v ss >/dev/null; then
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends iproute2
    fi
    check_ports
    if [[ ! -e $config_dir/.main-install ]]; then
        [[ ! -e $main_config && ! -e $panel_unit_file && ! -e $nginx_site && ! -L $nginx_link \
            && ! -e $app_dir && ! -L $app_dir && ! -e $panel_db_dir/x-ui.db ]] \
            || die 'Обнаружена уже существующая конфигурация BH22. Используйте чистый сервер.'
    fi
    local name
    for name in bh22 BH22; do
        local path=/usr/local/bin/$name
        if [[ -e $path || -L $path ]]; then
            [[ -L $path && $(readlink -- "$path") == "$app_dir/bin/bh22" ]] \
                || die "Команда $path уже существует."
        fi
    done

    install -d -m 0700 "$config_dir" "$config_dir/nginx-routes" /var/lib/bh22 "$panel_db_dir" "$panel_log_dir"
    install -m 0600 /dev/null "$config_dir/.main-install"
    say 'Устанавливаем системные зависимости BH22.'
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates curl git iproute2 openssh-client openssl python3 python3-bcrypt python3-pil python3-qrcode unzip age tzdata
    read_settings
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nginx certbot

    work_dir=$(mktemp -d /opt/.bh22-install.XXXXXXXX)
    trap 'rm -rf -- "$work_dir"' EXIT
    install_program
    configure_panel
    setup_public_https
    ln -sfn -- "$app_dir/bin/bh22" /usr/local/bin/bh22
    ln -sfn -- "$app_dir/bin/bh22" /usr/local/bin/BH22
    /usr/local/bin/bh22 init

    say 'Основной сервер BH22 готов.'
    say 'Введите bh22, чтобы открыть меню. Для подключения зарубежного сервера выберите «Добавить сервер» или запустите bh22 add-node.'
}

main "$@"

if [[ -t 0 && -t 1 ]]; then
    exec 9>&-
    /usr/local/bin/bh22
fi
