#!/usr/bin/env bash
set -euo pipefail

REPO="Ejz9/torii"
BRANCH="main"
RAW_BASE="https://raw.githubusercontent.com/${REPO}/${BRANCH}"

MODE=""
IFACE=""
TOKEN=""

usage() {
    cat <<EOF
Usage: sudo $0 <gateway|sidecar> [OPTIONS]

Modes:
    gateway (or torii)      Install the Torii eBPF Gateway
    sidecar (or shinshi)    Install the Shinshi Reverse Tunnel Sidecar

Options:
    -i, --interface <NIC>   Network interface for eBPF/XDP attachment (gateway only)
    -t, --token <TOKEN>     Enrollment token for Shinshi (starts immediately)
    -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        gateway|torii|sidecar|shinshi)
            MODE="$1"
            shift
            ;;
        -i|--interface)
            IFACE="${2:?Missing value for $1}"
            shift 2
            ;;
        -t|--token)
            TOKEN="${2:?Missing value for $1}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage
            exit 1
            ;;
    esac
done

if [[ -z "$MODE" ]]; then
    usage
    exit 1
fi

if [[ "$EUID" -ne 0 ]]; then
    echo "Error: Run this script with sudo or as root." >&2
    exit 1
fi

install_binary() {
    local bin="$1"
    local local_path="target/release/${bin}"

    if [[ -f "$local_path" ]]; then
        echo "==> Installing local build: $local_path"
        install -m 755 "$local_path" "/usr/local/bin/${bin}"
    else
        local arch tmp
        arch="$(uname -m)"
        local url="https://github.com/${REPO}/releases/latest/download/${bin}-linux-${arch}"
        echo "==> Downloading ${bin} for (${arch}) from GitHub Releases..."
        tmp="$(mktemp "/usr/local/bin/.${bin}.XXXXXX")"
        if ! curl -fsSL "$url" -o "$tmp"; then
            rm -f "$tmp"
            exit 1
        fi
        chmod 755 "$tmp"
        mv -f "$tmp" "/usr/local/bin/${bin}"
    fi
}

install_repo_file() {
    local rel_path="$1"
    local dest="$2"
    local mode="$3"
    local owner="$4"

    if [[ -f "$rel_path" ]]; then
        cp "$rel_path" "$dest"
    else
        echo "==> Fetching ${rel_path}..."
        curl -fsSL "${RAW_BASE}/${rel_path}" -o "$dest"
    fi
    chown "$owner" "$dest"
    chmod "$mode" "$dest"
}

select_interface() {
    if [[ -n "$IFACE" ]]; then
        return
    fi

    echo ""
    echo "Available network interfaces:"
    ip -br link | grep -v '^lo ' | awk '{printf "  - %-15s (%s)\n", $1, $2}' || true
    echo ""

    if [[ -r /dev/tty ]]; then
        read -rp "Enter the network interface for Torii (e.g. eth0, enp3s0): " IFACE </dev/tty
    fi
}

case "$MODE" in
    gateway|torii)
    echo "==> Setting up Torii..."
    id -u torii &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin torii

    install_binary "torii"

    mkdir -p /etc/torii /var/lib/torii
    chown root:torii /etc/torii
    chmod 750 /etc/torii
    chown -R torii:torii /var/lib/torii
    chmod 700 /var/lib/torii

    if [[ ! -f /etc/torii/config.toml ]]; then
        install_repo_file "install/config.toml" "/etc/torii/config.toml" "640" "root:torii"
        echo "==> Created default /etc/torii/config.toml (root:torii 0640)"
    else
        echo "==> Existing /etc/torii/config.toml preserved"
    fi

    if [[ ! -f /etc/torii/.env ]]; then
        select_interface
        if [[ -n "$IFACE" ]]; then
            printf "INTERFACE=%s\n" "$IFACE" > /etc/torii/.env
        else
            printf "# Set your public network interface before starting:\n# INTERFACE=eth0\n" > /etc/torii/.env
        fi
        chown root:torii /etc/torii/.env
        chmod 640 /etc/torii/.env
    fi

    install_repo_file "install/torii.service" "/etc/systemd/system/torii.service" "644" "root:root"
    systemctl daemon-reload

    if grep -qE '^INTERFACE=.+' /etc/torii/.env; then
        systemctl enable torii
        systemctl restart torii
        echo "==> Torii is enabled and running!"
    else
        systemctl enable torii
        echo "==> Torii installed. Set INTERFACE in /etc/torii/.env, then run: sudo systemctl start torii"
    fi
    ;;

sidecar|shinshi)
    echo "==> Installing Shinshi..."
    id -u shinshi &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin shinshi

    install_binary "shinshi"

    mkdir -p /etc/shinshi /var/lib/shinshi/certs
    chown root:shinshi /etc/shinshi
    chmod 750 /etc/shinshi
    chown -R shinshi:shinshi /var/lib/shinshi
    chmod 700 /var/lib/shinshi

    install_repo_file "install/shinshi.service" "/etc/systemd/system/shinshi.service" "644" "root:root"
    systemctl daemon-reload
    
    if [[ -z "$TOKEN" && ! -f /etc/shinshi/token && -r /dev/tty ]]; then
        read -rsp "Enter Shinshi enrollment token (or press Enter to configure later): " TOKEN </dev/tty
        echo ""
    fi
    if [[ -n "$TOKEN" ]]; then
        printf "%s\n" "$TOKEN" > /etc/shinshi/token
        chown root:shinshi /etc/shinshi/token
        chmod 640 /etc/shinshi/token
        systemctl enable shinshi
        systemctl start shinshi
        echo "==> Shinshi is enabled and running!"
    elif [[ -f /etc/shinshi/token ]]; then
        systemctl enable shinshi
        systemctl restart shinshi
        echo "==> Existing token found; Shinshi is enabled and running!"
    else
        systemctl enable shinshi
        echo "==> Shinshi installed. Write token to /etc/shinshi/token (chmod 640, root:shinshi), then run: sudo systemctl start shinshi"
    fi
    ;;
esac
