#!/bin/bash
# Обновление помощника и профиля на уже настроенном сервере «Свой VPN».
set -euo pipefail
trap '' HUP
umask 077
cd "$(dirname "$0")"
name="${PC_KEY:-clash}"
dest=/usr/local/bin/vpn
out="${VPN_OUT:-/root/vpn-keys}"
die() { echo "$*" >&2; exit 1; }

[[ "$name" =~ ^[a-zA-Z0-9_-]{1,32}$ ]] || die "Некорректное имя ключа."
exec 9>/run/vpn-setup.lock
flock -w 90 9 || die "На сервере идёт установка. Повтори позже."
[ -x "$dest" ] && grep -q '^VPN_VERSION=' "$dest" || die "Помощник «Свой VPN» не найден. Для установки выбери режим 1."
mode=""
profile="$out/$name.yaml"
if [ -f "$profile" ]; then
  # vpn yaml сохраняет команду экспорта во второй строке профиля.
  header=$(head -n 2 "$profile")
  if [[ "$header" == *"vpn yaml $name --all"* ]]; then mode=--all; fi
fi

# Проверяем ключ и конфиг до замены помощника. Старый профиль сохраняется до
# завершения всех запрошенных действий, включая проверку нового входа.
mkdir -p "$out"
stage=$(mktemp -d "$out/.refresh-XXXXXXXX")
tmp=""
trap 'rm -f -- "$tmp" "$stage/$name.yaml"; rmdir "$stage"' EXIT
render_profile() {
  local result
  if ! result=$(VPN_OUT="$stage" bash ./vpn yaml "$name" "$mode"); then
    die "$result"
  fi
}
render_profile
tmp=$(mktemp /usr/local/bin/.vpn-XXXXXXXX)
install -m 755 ./vpn "$tmp"
mv -f "$tmp" "$dest"
"$dest" protect-config >&2 || die "Проверь права на файл настроек Xray."
if [ "${ENABLE_GRPC:-}" = 1 ]; then
  "$dest" grpc on >&2 || die "Помощник обновлён. Не удалось включить или проверить gRPC. Выполни vpn status и повтори режим 3 без включения gRPC."
  render_profile
fi
[ -s "$stage/$name.yaml" ] || die "Профиль не создан."
mv -fT -- "$stage/$name.yaml" "$profile"
echo "===VPN-INFO mode=refresh version=$("$dest" version)==="
echo "===VPN-FILE vpn-$name.yaml==="
base64 -w 76 "$profile"
echo "===VPN-END==="
