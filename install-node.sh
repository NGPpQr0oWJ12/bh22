#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077

fail() { printf 'Ошибка: %s\n' "$1" >&2; exit 1; }

[[ $EUID == 0 ]] || fail 'Запустите установщик через sudo bash install-node.sh.'
[[ -t 0 && -t 1 ]] || fail 'Для выбора параметров и показа кода нужен интерактивный терминал.'
[[ -r /etc/os-release && -d /run/systemd/system ]] || fail 'Нужен Debian или Ubuntu с systemd.'
# shellcheck disable=SC1091
source /etc/os-release
case ${ID:-} in debian|ubuntu) ;; *) fail 'Поддерживаются Debian и Ubuntu.' ;; esac

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
for file in lib/artifacts.sh lib/node_pair.py derp-failover/relay_agent.py; do
    [[ -f "$repo_dir/$file" ]] || fail "В копии проекта отсутствует $file."
done
# shellcheck source=lib/artifacts.sh
source "$repo_dir/lib/artifacts.sh"

printf '\nBH22 · установка зарубежного узла\n\n'
while true; do
    read -r -p 'Двухбуквенный код страны, например DE: ' country
    [[ $country =~ ^[A-Za-z]{2}$ ]] && break
    printf 'Введите две латинские буквы.\n'
done
country=${country^^}
read -r -p "Название узла [$country]: " label
label=${label:-$country}
read -r -p 'Европейский DERP, код региона или полное имя [fra]: ' relay
relay=${relay:-fra}
read -r -p 'Публичный IPv4 или DNS-имя для резервного SSH [пропустить]: ' host
printf '\nСтрана %s, узел «%s», DERP %s.\n' "$country" "$label" "$relay"
printf 'Будут установлены Xray, Tailcat и службы BH22.\n'
read -r -p 'Продолжить? [д/Н]: ' answer
case $answer in д|Д|y|Y) ;; *) printf 'Установка отменена.\n'; exit 0 ;; esac

printf '\nУстановка системных пакетов…\n'
apt-get update
apt-get install -y ca-certificates curl openssh-server python3 tar gzip unzip

install -d -m 0755 /opt/bh22/bin /opt/bh22/lib /opt/ru-edge-failover
install -d -m 0700 /etc/bh22 /etc/ru-edge-failover /var/lib/bh22
bh22_install_tailcat /opt/bh22/bin/tailcat
bh22_install_xray /opt/bh22/bin/xray
install -m 0644 "$repo_dir/lib/node_pair.py" /opt/bh22/lib/node_pair.py
install -m 0644 "$repo_dir/derp-failover/relay_agent.py" /opt/ru-edge-failover/relay_agent.py

helper=(/usr/bin/python3 /opt/bh22/lib/node_pair.py)
printf '\nНастройка локального выхода и доступа для сопряжения…\n'
"${helper[@]}" configure "$country" "$label" "$relay" "$host"
pair_code=$("${helper[@]}" issue)

printf '\nВставьте этот одноразовый код в главный BH22. Держите его в секрете.\n'
printf 'Код действует 30 минут и допускает повтор того же запроса, если ответ потерялся.\n\n'
printf '%s\n\n' "$pair_code"
unset pair_code
