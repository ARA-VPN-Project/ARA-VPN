#!/bin/sh
# Debian bootstrap. Only --apply and --setup-panel need root.
set -eu

die() { printf 'ARA: %s\n' "$*" >&2; exit 1; }

roles() {
    cat <<'EOF'
Роль этого узла / Role of this host
  1  server     Главный сервер с панелью и входом для клиентов / Panel and Edge
  2  exit       Зарубежный сервер, через который выходит трафик / Foreign Exit
  3  control    Только панель управления / Control panel only
  4  client     Подключить этот компьютер к VPN / Debian client
  5  ingress    Только вход для клиентов, панель уже есть / Edge only (edge)
  6  exit-site  Зарубежный выход с возможностью разместить сайт / Exit with optional HTTPS site
  0  Отмена / Cancel
EOF
}
usage() {
    printf '%s\n' 'install.sh RELEASE_HTTPS_BASE VERSION MANIFEST_SHA256 [ROLE|menu] [--check|--apply|--setup-panel]' \
        'install.sh --dry-run [ROLE|menu] [--check|--apply|--setup-panel]' \
        'По умолчанию только проверка пакетов / Defaults to package verification only.' \
        '--dry-run   Без сети и установки / Offline preview, no installation'
    printf '%s\n' 'install.sh --local DIRECTORY VERSION MANIFEST_SHA256 [ROLE|menu] [--check|--apply|--setup-panel]'
    roles
}
guidance() {
    case "$role" in
        exit|exit-site) cat <<'EOF'
На панели добавьте выход foreign, профиль транспорта и связь от входа.
On Control create a foreign node, a transport profile and a link from Edge.
Передайте на Exit только exitin-<link>.json по защищённому каналу и подготовьте TLS.
Securely transfer only exitin-<link>.json to Exit and provision TLS there.
Проверка от имени службы / Check as the service user
  /usr/lib/ara/sing-box check -c /etc/ara-exit/exit.json
Запуск службы и открытие портов вручную / Service activation and firewall are manual.
EOF
            if [ "$role" = exit-site ]; then
                printf '%s\n' 'Проверка настроек сайта / Check the optional site configuration' \
                    '  ara site check --config /etc/ara-site/site.json' \
                    'Сайт запускается отдельно / Start the site separately. See docs/EXIT_SITE.md'
            fi
            ;;
        ingress|edge|server) cat <<'EOF'
Привяжите выход на панели, подготовьте TLS и /etc/ara-edge/edge.json.
Link the exit on Control, provision TLS and configure /etc/ara-edge/edge.json.
Адаптер exitch-<link>.json слушает только loopback / Keep the Edge adapter on loopback.
EOF
            ;;
        control) printf '%s\n' 'Для первой настройки панели / First-time panel setup  --setup-panel' ;;
        client) printf '%s\n' 'Получите личную ссылку подписки / Obtain a private subscription link from Control.' ;;
    esac
    printf '%s\n' 'Инструкция по ролям / Pairing guide  docs/INSTALL_ROLES.md'
}

preview=no
local_dir=
case "${1-}" in
    -h|--help|--roles) usage; exit 0 ;;
    --dry-run) preview=yes; shift ;;
    --local)
        [ "$#" -ge 4 ] || { usage >&2; exit 1; }
        shift
        local_dir=$(cd -- "$1" && pwd -P)
        ;;
esac
if [ "$preview" = no ]; then
    [ "$#" -ge 3 ] || { usage >&2; exit 1; }
    base=${1%/}
    version=$2
    expected=$3
    shift 3
    if [ -z "$local_dir" ]; then
        case "$base" in https://?*) ;; *) die 'release URL must use HTTPS' ;; esac
        case "$base" in *[!a-zA-Z0-9./:_-]*) die 'invalid release URL' ;; esac
    fi
    case "$version" in ''|*[!0-9.a-z~-]*) die 'invalid release version' ;; esac
    case "$expected" in ''|*[!0-9a-f]*) die 'invalid SHA-256' ;; esac
    [ "${#expected}" = 64 ] || die 'expected a 64-character manifest SHA-256'
fi
[ "$#" -le 2 ] || { usage >&2; exit 1; }
role=${1-menu}
mode=${2---check}
interactive=no
if [ "$role" = menu ]; then
    [ -t 0 ] || die 'Укажите роль явно без терминала / Specify a role explicitly without a terminal'
    interactive=yes
    roles >&2
    printf 'Выбор / Choice [0] > ' >&2
    IFS= read -r choice || exit 1
    case "$choice" in
        1|server) role=server ;;
        2|exit) role=exit ;;
        3|control) role=control ;;
        4|client) role=client ;;
        5|edge|ingress) role=ingress ;;
        6|exit-site) role=exit-site ;;
        0|'') exit 0 ;;
        *) die 'Неизвестная роль / Invalid role' ;;
    esac
fi
case "$role" in
    client|exit-site) packages='ara-engine ara' ;;
    edge|ingress) packages='ara-engine ara ara-edge' ;;
    exit) packages='ara-engine' ;;
    control) packages='ara-control' ;;
    server) packages='ara-engine ara-edge ara-control' ;;
    *) die 'Выберите роль / Choose ingress, edge, exit, exit-site, control, client or server' ;;
esac
case "$mode" in --check|--apply|--setup-panel) ;; *) die 'use --apply or --setup-panel to install' ;; esac
if [ "$mode" = --setup-panel ]; then
    case "$role" in
        control) packages='ara-engine ara ara-control' ;;
        server) packages='ara-engine ara ara-edge ara-control' ;;
        *) die '--setup-panel requires the control or server role' ;;
    esac
fi
if [ "$interactive" = yes ] || [ "$preview" = yes ] || [ "$role" = exit ] || [ "$role" = exit-site ] || [ "$role" = ingress ]; then
    printf 'Роль / Role = %s\nПакеты / Packages = %s\nРежим / Mode = %s\n' "$role" "$packages" "$mode"
    guidance
fi
[ "$preview" = no ] || exit 0
if [ "$interactive" = yes ] && [ "$mode" != --check ]; then
    printf 'Подтвердите установку / Confirm installation [y/N] > ' >&2
    IFS= read -r answer || exit 1
    case "$answer" in y|Y|да|Да) ;; *) exit 0 ;; esac
fi
[ "$mode" = --check ] || [ "$(id -u)" = 0 ] || die '--apply requires root'
[ -r /etc/os-release ] && [ "$(sed -n 's/^ID=//p' /etc/os-release)" = debian ] ||
    die 'this installer supports Debian'
arch=$(dpkg --print-architecture)
case "$arch" in amd64|arm64|armhf) ;; *) die "unsupported architecture: $arch" ;; esac

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM
download() {
    if [ -n "$local_dir" ]; then
        [ -f "$local_dir/$1" ] && [ ! -L "$local_dir/$1" ] || die "file missing or symlink: $1"
        cp "$local_dir/$1" "$2"
        return
    fi
    curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --connect-timeout 10 --max-time 300 --output "$2" "$base/$1"
}
verify() {
    actual=$(sha256sum "$2")
    [ "${actual%% *}" = "$1" ] || die "SHA-256 mismatch: ${2##*/}"
}
manifest="SHA256SUMS-$arch"
download "$manifest" "$stage/$manifest"
verify "$expected" "$stage/$manifest"
manifest_digest() {
    digest=$(awk -v file="$1" '$2 == file { digest = $1; count++ } END { if (count == 1) print digest }' "$stage/$manifest")
    case "$digest" in ''|*[!0-9a-f]*) die "invalid or missing digest for $1" ;; esac
    [ "${#digest}" = 64 ] || die "invalid digest for $1"
    printf '%s\n' "$digest"
}
if [ "$mode" = --setup-panel ]; then
    download configure-panel.sh "$stage/configure-panel.sh"
    digest=$(manifest_digest configure-panel.sh)
    verify "$digest" "$stage/configure-panel.sh"
fi
set --
for package in $packages; do
    current=$(dpkg-query -W -f='${db:Status-Abbrev} ${Version}' "$package" 2>/dev/null || true)
    case "$current" in
        "ii  $version"|'') ;;
        'ii '*) die "installed $package has a different version; use the signed ARA updater" ;;
        'rc '*|'un '*|'pn '*) ;; # known not-installed/purged states are safe for a fresh install
        *) die "package $package is in a partial state; inspect dpkg before continuing" ;;
    esac
    file="${package}_${version}_${arch}.deb"
    digest=$(manifest_digest "$file")
    download "$file" "$stage/$file"
    verify "$digest" "$stage/$file"
    [ "$(dpkg-deb -f "$stage/$file" Package)" = "$package" ] &&
        [ "$(dpkg-deb -f "$stage/$file" Version)" = "$version" ] &&
        [ "$(dpkg-deb -f "$stage/$file" Architecture)" = "$arch" ] ||
        die "package identity mismatch: $file"
    set -- "$@" "$stage/$file"
done
apt-get --simulate --no-remove --no-install-recommends install "$@"
if [ "$mode" != --check ]; then
    apt-get --assume-yes --no-remove --no-install-recommends install "$@" </dev/null
    if [ "$mode" = --setup-panel ]; then sh "$stage/configure-panel.sh"; fi
else
    printf '%s\n' 'Packages verified. Add --apply to install.'
fi
