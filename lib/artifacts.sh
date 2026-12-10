# shellcheck shell=bash
# SHA-256 digests of the release assets published by the upstream maintainers.

bh22_arch() {
    case "$(uname -m)" in
        x86_64) printf 'amd64\n' ;;
        aarch64) printf 'arm64\n' ;;
        *) printf 'Архитектура %s не поддерживается.\n' "$(uname -m)" >&2; return 1 ;;
    esac
}

bh22_download_asset() {
    local url=$1 expected=$2 destination=$3
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --connect-timeout 20 --max-time 300 --retry 3 --output "$destination" "$url" || return
    if ! printf '%s  %s\n' "$expected" "$destination" | sha256sum --check --status; then
        printf 'Проверка SHA-256 не пройдена для %s.\n' "${url##*/}" >&2
        return 1
    fi
}

bh22_install_tailcat() (
    local destination=$1 architecture digest work
    architecture=$(bh22_arch) || return
    case "$architecture" in
        amd64) digest=46a243659c28249f42702ecad4af136a388d5c8f7a77a7eaaa77f98495d5ba61 ;;
        arm64) digest=15146751ae42730c93fa13ebf609c462c8d167bcfda0b67f8f9c337eb4981e99 ;;
    esac

    work=$(mktemp -d) || return
    trap 'rm -rf -- "$work"' EXIT
    bh22_download_asset \
        "https://github.com/tailscale/tailcat/releases/download/v0.8.0/tailcat_0.8.0_linux_${architecture}.tar.gz" \
        "$digest" "$work/tailcat.tar.gz" || return
    tar --extract --gzip --file "$work/tailcat.tar.gz" --directory "$work" --no-same-owner tailcat || return
    install -m 0755 -- "$work/tailcat" "$destination"
)

bh22_install_xray() (
    local destination=$1 architecture name digest work
    architecture=$(bh22_arch) || return
    case "$architecture" in
        amd64)
            name=Xray-linux-64.zip
            digest=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82
            ;;
        arm64)
            name=Xray-linux-arm64-v8a.zip
            digest=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be
            ;;
    esac

    work=$(mktemp -d) || return
    trap 'rm -rf -- "$work"' EXIT
    bh22_download_asset "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/$name" \
        "$digest" "$work/xray.zip" || return
    unzip -q "$work/xray.zip" xray -d "$work" || return
    install -m 0755 -- "$work/xray" "$destination"
)

bh22_extract_panel() {
    local destination=$1 architecture digest
    architecture=$(bh22_arch) || return
    case "$architecture" in
        amd64) digest=1ec662ba9339c97e827e8f6ddf6f3487421203dc95151bb587f68399416bafd2 ;;
        arm64) digest=0c86dbb958849a92f0c80203267b74055cb1783066fba5570784ab30b82d10c3 ;;
    esac

    bh22_download_asset "https://github.com/MHSanaei/3x-ui/releases/download/v3.12.0/x-ui-linux-${architecture}.tar.gz" \
        "$digest" "$destination/3x-ui.tar.gz" || return
    tar --extract --gzip --file "$destination/3x-ui.tar.gz" --directory "$destination" --no-same-owner
}
