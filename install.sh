#!/usr/bin/env bash
# ==============================================================================
# SecurePC — Production Turnkey Linux & Solaris Installer (install.sh)
# Author:  CROW Innovations (https://crowinnovations.com)
# License: GNU General Public License v3.0 (GPL-3.0)
# GitHub:  https://github.com/CROWInnovations/SecurePC
#
# Installs SecurePC into hardened root-owned system locations:
#   - /usr/local/lib/securepc/   (immutable 0755 root:root runtime & backends)
#   - /etc/securepc/             (admin configuration & custom allow/blocklists)
#   - /var/lib/securepc/         (Worldwide RIR GeoIP tables & compiled rules)
#   - /var/log/securepc/         (tamper-protected 0750 root:securepc audit logs)
#   - /usr/local/bin/securepc
# ==============================================================================
set -euo pipefail

PATH="/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin:/usr/bin:/bin"
export PATH

SCRIPT_DIR="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd -P)"
SRC_BIN_DIR="${SCRIPT_DIR}/bin"
SRC_ETC_DIR="${SCRIPT_DIR}/etc"
SRC_LISTS_DIR="${SCRIPT_DIR}/lists"
SRC_WEB_DIR="${SCRIPT_DIR}/web"

INSTALL_ROOT="/usr/local/lib/securepc"
DEST_BIN_DIR="${INSTALL_ROOT}/bin"
DEST_WEB_DIR="${INSTALL_ROOT}/web"
CONF_DIR="/etc/securepc"
VAR_LIB_DIR="/var/lib/securepc"
DEST_LISTS_DIR="${VAR_LIB_DIR}/lists"
DEST_RULES_DIR="${VAR_LIB_DIR}/rules"
DEST_KEYS_DIR="${VAR_LIB_DIR}/keys"
VAR_LOG_DIR="/var/log/securepc"

BACKEND_OPT=""
BROWSER_POL_OPT=""
PUBLIC_SSH_OPT=""

usage() {
    cat <<'EOF'
Usage: sudo ./install.sh [OPTIONS]

Options:
  --backend <auto|nftables|iptables|solaris_ipf>  Select firewall engine (default: auto)
  --no-browser-policy                             Skip Firefox/Chromium DoH & ECH lock policies
  --no-public-ssh-block                           Allow outbound public Internet SSH (sets BLOCK_PUBLIC_SSH=0)
  -h, --help                                      Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --backend)
            shift
            BACKEND_OPT="${1:-auto}"
            ;;
        --backend=*)
            BACKEND_OPT="${1#*=}"
            ;;
        --no-browser-policy)
            BROWSER_POL_OPT="0"
            ;;
        --no-public-ssh-block)
            PUBLIC_SSH_OPT="0"
            ;;
        -h|--help)
            if [ -f "${SRC_BIN_DIR}/securepc-banner.sh" ]; then
                # shellcheck disable=SC1091
                . "${SRC_BIN_DIR}/securepc-banner.sh"
                print_securepc_banner
                echo ""
            fi
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
    shift
done

if [ "$(id -u)" -ne 0 ]; then
    echo "Elevating to root via sudo..."
    exec sudo "$0" \
        ${BACKEND_OPT:+--backend "${BACKEND_OPT}"} \
        $( [ "${BROWSER_POL_OPT}" = "0" ] && echo "--no-browser-policy" || true ) \
        $( [ "${PUBLIC_SSH_OPT}" = "0" ] && echo "--no-public-ssh-block" || true )
fi

if [ -f "${SRC_BIN_DIR}/securepc-banner.sh" ]; then
    # shellcheck disable=SC1091
    . "${SRC_BIN_DIR}/securepc-banner.sh"
    print_securepc_banner
    echo ""
fi

TARGET_USER="${SUDO_USER:-}"
if [ -z "${TARGET_USER}" ] && [ -n "${PKEXEC_UID:-}" ] && [ "${PKEXEC_UID}" != "0" ]; then
    TARGET_USER="$(getent passwd "${PKEXEC_UID}" | cut -d: -f1 || true)"
fi
if [ -z "${TARGET_USER}" ]; then
    TARGET_USER="$(logname 2>/dev/null || echo "")"
fi
if [ -z "${TARGET_USER}" ] || [ "${TARGET_USER}" = "root" ]; then
    TARGET_USER="$(ps -eo user=,args= 2>/dev/null | awk '/securepc-(tray|console)\.py/ && $1 != "root" {print $1; exit}' || true)"
fi
if [ "${TARGET_USER}" = "root" ]; then
    TARGET_USER=""
fi

on_install_error() {
    local ec=$?
    echo "" >&2
    echo "[!] SecurePC installation encountered an error (exit code ${ec})." >&2
    echo "    Cleaning up any partial temporary firewall state..." >&2
    if [ -x "${DEST_BIN_DIR}/disable-securepc-firewall.sh" ]; then
        "${DEST_BIN_DIR}/disable-securepc-firewall.sh" --quiet || true
    fi
    exit "${ec}"
}
trap on_install_error ERR

echo "==> [1/8] Checking required system packages (firewall engine, openssl, python3, iproute2, rsyslog, logrotate, acl)..."
install_missing_linux_pkgs() { # SECUREPC_FULL_AUDIT_PATCH_V13: Ubuntu/Debian, RHEL/Fedora, Arch, openSUSE, Alpine
    if command -v apt-get >/dev/null 2>&1; then
        local pkgs=()
        command -v openssl >/dev/null 2>&1   || pkgs+=("openssl")
        command -v python3 >/dev/null 2>&1   || pkgs+=("python3")
        python3 -c "import cryptography" >/dev/null 2>&1 || pkgs+=("python3-cryptography")
        command -v ss >/dev/null 2>&1        || pkgs+=("iproute2")
        command -v logrotate >/dev/null 2>&1 || pkgs+=("logrotate")
        command -v setfacl >/dev/null 2>&1   || pkgs+=("acl")
        command -v pkexec >/dev/null 2>&1    || { apt-cache show pkexec >/dev/null 2>&1 && pkgs+=("pkexec") || pkgs+=("policykit-1"); }
        if ! ls /usr/lib/*/libsqlcipher.so* /usr/lib/libsqlcipher.so* >/dev/null 2>&1; then
            for _sc in libsqlcipher2 libsqlcipher1 libsqlcipher0; do
                if apt-cache show "${_sc}" >/dev/null 2>&1; then
                    pkgs+=("${_sc}")
                    break
                fi
            done
        fi
        if [ "${BACKEND_OPT}" = "iptables" ]; then
            command -v iptables >/dev/null 2>&1 || pkgs+=("iptables")
            command -v ipset >/dev/null 2>&1    || pkgs+=("ipset")
        elif ! command -v nft >/dev/null 2>&1; then
            if apt-cache show nftables >/dev/null 2>&1; then
                pkgs+=("nftables")
            else
                command -v iptables >/dev/null 2>&1 || pkgs+=("iptables")
                command -v ipset >/dev/null 2>&1    || pkgs+=("ipset")
            fi
        fi
        if [ "${#pkgs[@]}" -gt 0 ]; then
            DEBIAN_FRONTEND=noninteractive apt-get update -qq
            DEBIAN_FRONTEND=noninteractive apt-get install -y "${pkgs[@]}"
        fi
        # Optional GUI tray & PNG icon dependencies (single non-blocking batch; never stalls headless servers or upgrades)
        if [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] || [ -d /usr/share/xsessions ]; then
            local gui_pkgs=()
            for _gp in python3-pil python3-gi gir1.2-ayatanaappindicator3-0.1 libnotify-bin; do
                if ! dpkg -s "${_gp}" >/dev/null 2>&1 && apt-cache show "${_gp}" >/dev/null 2>&1; then
                    gui_pkgs+=("${_gp}")
                fi
            done
            if [ "${#gui_pkgs[@]}" -gt 0 ]; then
                DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=5 install -y "${gui_pkgs[@]}" >/dev/null 2>&1 || true
            fi
        fi
    elif command -v dnf >/dev/null 2>&1; then
        local pkgs=()
        command -v openssl >/dev/null 2>&1   || pkgs+=("openssl")
        command -v python3 >/dev/null 2>&1   || pkgs+=("python3")
        python3 -c "import cryptography" >/dev/null 2>&1 || pkgs+=("python3-cryptography")
        command -v ss >/dev/null 2>&1        || pkgs+=("iproute")
        command -v logrotate >/dev/null 2>&1 || pkgs+=("logrotate")
        command -v setfacl >/dev/null 2>&1   || pkgs+=("acl")
        command -v pkexec >/dev/null 2>&1    || pkgs+=("polkit")
        command -v nft >/dev/null 2>&1       || pkgs+=("nftables")
        ls /usr/lib64/libsqlcipher.so* /usr/lib/libsqlcipher.so* >/dev/null 2>&1 || pkgs+=("sqlcipher")
        if [ "${#pkgs[@]}" -gt 0 ]; then
            dnf install -y "${pkgs[@]}" || true
        fi
    elif command -v yum >/dev/null 2>&1; then
        local pkgs=()
        command -v openssl >/dev/null 2>&1   || pkgs+=("openssl")
        command -v python3 >/dev/null 2>&1   || pkgs+=("python3")
        python3 -c "import cryptography" >/dev/null 2>&1 || pkgs+=("python3-cryptography")
        command -v ss >/dev/null 2>&1        || pkgs+=("iproute")
        command -v logrotate >/dev/null 2>&1 || pkgs+=("logrotate")
        command -v setfacl >/dev/null 2>&1   || pkgs+=("acl")
        command -v pkexec >/dev/null 2>&1    || pkgs+=("polkit")
        command -v nft >/dev/null 2>&1       || { command -v iptables >/dev/null 2>&1 || pkgs+=("iptables" "ipset"); }
        ls /usr/lib64/libsqlcipher.so* /usr/lib/libsqlcipher.so* >/dev/null 2>&1 || pkgs+=("sqlcipher")
        if [ "${#pkgs[@]}" -gt 0 ]; then
            yum install -y "${pkgs[@]}" || true
        fi
    elif command -v pacman >/dev/null 2>&1; then
        local pkgs=()
        command -v openssl >/dev/null 2>&1   || pkgs+=("openssl")
        command -v python3 >/dev/null 2>&1   || pkgs+=("python")
        python3 -c "import cryptography" >/dev/null 2>&1 || pkgs+=("python-cryptography")
        command -v ss >/dev/null 2>&1        || pkgs+=("iproute2")
        command -v logrotate >/dev/null 2>&1 || pkgs+=("logrotate")
        command -v setfacl >/dev/null 2>&1   || pkgs+=("acl")
        command -v pkexec >/dev/null 2>&1    || pkgs+=("polkit")
        command -v nft >/dev/null 2>&1       || pkgs+=("nftables")
        ls /usr/lib/libsqlcipher.so* >/dev/null 2>&1 || pkgs+=("sqlcipher")
        if [ "${#pkgs[@]}" -gt 0 ]; then
            pacman -Sy --noconfirm "${pkgs[@]}"
        fi
    elif command -v zypper >/dev/null 2>&1; then
        local pkgs=()
        command -v openssl >/dev/null 2>&1   || pkgs+=("openssl")
        command -v python3 >/dev/null 2>&1   || pkgs+=("python3")
        python3 -c "import cryptography" >/dev/null 2>&1 || pkgs+=("python3-cryptography")
        command -v ss >/dev/null 2>&1        || pkgs+=("iproute2")
        command -v logrotate >/dev/null 2>&1 || pkgs+=("logrotate")
        command -v setfacl >/dev/null 2>&1   || pkgs+=("acl")
        command -v pkexec >/dev/null 2>&1    || pkgs+=("polkit")
        command -v nft >/dev/null 2>&1       || pkgs+=("nftables")
        ls /usr/lib64/libsqlcipher.so* /usr/lib/libsqlcipher.so* >/dev/null 2>&1 || pkgs+=("sqlcipher")
        if [ "${#pkgs[@]}" -gt 0 ]; then
            zypper --non-interactive install "${pkgs[@]}" || true
        fi
    elif command -v apk >/dev/null 2>&1; then
        local pkgs=()
        command -v openssl >/dev/null 2>&1   || pkgs+=("openssl")
        command -v python3 >/dev/null 2>&1   || pkgs+=("python3")
        python3 -c "import cryptography" >/dev/null 2>&1 || pkgs+=("py3-cryptography")
        command -v ss >/dev/null 2>&1        || pkgs+=("iproute2-ss")
        command -v logrotate >/dev/null 2>&1 || pkgs+=("logrotate")
        command -v setfacl >/dev/null 2>&1   || pkgs+=("acl")
        command -v pkexec >/dev/null 2>&1    || pkgs+=("polkit")
        command -v nft >/dev/null 2>&1       || pkgs+=("nftables")
        ls /usr/lib/libsqlcipher.so* >/dev/null 2>&1 || pkgs+=("sqlcipher-libs")
        if [ "${#pkgs[@]}" -gt 0 ]; then
            apk add --no-cache "${pkgs[@]}" || true
        fi
    fi
    return 0
}

if [ "$(uname -s)" = "Linux" ]; then
    install_missing_linux_pkgs
fi

echo "==> [2/8] Installing hardened root-owned runtime (/usr/local/lib/securepc) & config (/etc/securepc)..."
install -d -o root -g root -m 0755 "${INSTALL_ROOT}" "${DEST_BIN_DIR}" "${DEST_WEB_DIR}" "${CONF_DIR}" "${VAR_LIB_DIR}" "${DEST_LISTS_DIR}"
install -d -o root -g root -m 0750 "${DEST_RULES_DIR}"
install -d -o root -g root -m 0700 "${DEST_KEYS_DIR}" "${VAR_LIB_DIR}/hardening" "${VAR_LIB_DIR}/hardening/snapshots" "${VAR_LIB_DIR}/hardening/quarantine" "${VAR_LIB_DIR}/ui_prefs" "${VAR_LIB_DIR}/llm" "${VAR_LIB_DIR}/comms" "${VAR_LIB_DIR}/os_telemetry" "${VAR_LIB_DIR}/reports"
install -d -o root -g root -m 0755 "${VAR_LIB_DIR}/engine" "${VAR_LIB_DIR}/engine/llama" "${VAR_LIB_DIR}/models"

# Install runtime executables & libraries owned strictly by root:root (eliminates /home LPE risk)
MANAGED_BIN_FILES=(
    securepc-banner.sh
    securepc-lib.sh
    securepc
    enable-securepc-firewall.sh
    disable-securepc-firewall.sh
    securepc-login-notify.sh
    securepc-gui-notify.sh
    build-firewall-ruleset.py
    build-ip-lists.py
    securepc-browser-policy.py
    securepc_geo_cert.py
    securepc_pqc_crypto.py
    securepc_platform.py
    securepc_hardening.py
    securepc_remediate.py
    securepc_cli_ui.py
    securepc_db.py
    securepc_forensics.py
    securepc_privesc_scanner.py
    securepc_ipc.py
    securepc_x11_icon.py
    securepc-console.py
    securepc-tray.py
    securepc-admin-helper
    securepc-lookup.py
    securepc-update.py
    securepc-access-engine.py
    securepc-monitor.py
    securepc_input_guard.py
    securepc_world_atlas.py
    securepc_supply_chain.py
    securepc_transfers.py
    securepc_heatmaps.py
    securepc_browser_quic.py
    securepc_binary_trust.py
    securepc_gguf_recon.py
    securepc_llama_sandbox.py
    securepc_llm_engine.py
    securepc_telemetry_db.py
    securepc_comms_alerts.py
    securepc_report_gen.py
    securepc_showcase.py
)
for f in "${MANAGED_BIN_FILES[@]}"; do
    install -o root -g root -m 0755 "${SRC_BIN_DIR}/${f}" "${DEST_BIN_DIR}/${f}"
done
MANAGED_WEB_FILES=(
    index.html
    styles.css
    app.js
    shield-icon.png
    shield-icon-64.png
    favicon.ico
    manifest.webmanifest
)
if [ -d "${SRC_WEB_DIR}" ]; then
    for wf in "${MANAGED_WEB_FILES[@]}"; do
        [ -f "${SRC_WEB_DIR}/${wf}" ] && install -o root -g root -m 0644 "${SRC_WEB_DIR}/${wf}" "${DEST_WEB_DIR}/${wf}"
    done
    if [ -f "${SCRIPT_DIR}/securepc_banner.jpg" ]; then
        install -o root -g root -m 0644 "${SCRIPT_DIR}/securepc_banner.jpg" "${DEST_WEB_DIR}/banner.jpg"
        MANAGED_WEB_FILES+=("banner.jpg")
    fi
    if [ -f "${SRC_WEB_DIR}/shield-icon.png" ]; then
        if [ -d /usr/share/pixmaps ]; then
            install -o root -g root -m 0644 "${SRC_WEB_DIR}/shield-icon.png" /usr/share/pixmaps/securepc.png
        fi
        /usr/bin/python3 -I -c '
import os, sys
try:
    from PIL import Image
    im = Image.open(sys.argv[1]).convert("RGBA")
    for sz in (16, 24, 32, 48, 64, 128, 256):
        d = f"/usr/share/icons/hicolor/{sz}x{sz}/apps"
        if os.path.isdir(d):
            im.resize((sz, sz), Image.Resampling.LANCZOS).save(os.path.join(d, "securepc.png"), format="PNG")
except Exception:
    pass
' "${SRC_WEB_DIR}/shield-icon.png" 2>/dev/null || true
        if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -d /usr/share/icons/hicolor ]; then
            gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
        fi
    fi
fi
if [ -d /usr/share/applications ]; then
    cat <<EOF > /usr/share/applications/securepc-console.desktop
[Desktop Entry]
Type=Application
Name=SecurePC Console
GenericName=Firewall & Post-Quantum Forensic Dashboard
Comment=Launch the offline localhost SecurePC Firewall, Network Telemetry & Forensic Dashboard
Exec=/usr/bin/python3 ${DEST_BIN_DIR}/securepc-tray.py --open live
Icon=securepc
StartupWMClass=SecurePC
Terminal=false
Categories=System;Security;Monitor;Network;
Keywords=firewall;nftables;security;forensics;pqc;securepc;
StartupNotify=true
EOF
    chmod 0644 /usr/share/applications/securepc-console.desktop
fi
if [ -d /usr/share/polkit-1/actions ] && [ -f "${SRC_ETC_DIR}/com.crowinnovations.securepc.policy" ]; then
    install -o root -g root -m 0644 "${SRC_ETC_DIR}/com.crowinnovations.securepc.policy" /usr/share/polkit-1/actions/com.crowinnovations.securepc.policy
fi
install -o root -g root -m 0755 "${SCRIPT_DIR}/uninstall.sh" "${INSTALL_ROOT}/uninstall.sh"
if [ -f "${SCRIPT_DIR}/VERSION" ]; then
    install -o root -g root -m 0644 "${SCRIPT_DIR}/VERSION" "${INSTALL_ROOT}/VERSION"
fi
rm -f "${DEST_BIN_DIR}/securepc-ctl" /usr/local/bin/securepc-ctl /usr/sbin/securepc-ctl /usr/share/applications/securepc.desktop 2>/dev/null || true

# Prune obsolete files, stale Python __pycache__/*.pyc bytecode, and retired assets from prior versions
# while strictly preserving /etc/securepc configs, /var/lib/securepc/{keys,events.db*,models,...} & /var/log/securepc.
/usr/bin/python3 -I "${DEST_BIN_DIR}/securepc-update.py" \
    --cleanup-installed \
    --src-dir "${SCRIPT_DIR}" \
    --install-root "${INSTALL_ROOT}" \
    --lists-dir "${DEST_LISTS_DIR}" || true

# Remove any legacy Python-packaged securepc entry-point wrappers (e.g. 'from securepc.cli import main')
TARGET_HOME_EARLY=""
if [ -n "${TARGET_USER}" ]; then
    TARGET_HOME_EARLY="$(getent passwd "${TARGET_USER}" | cut -d: -f6 || true)"
fi
for legacy_bin in \
    /usr/sbin/securepc \
    /usr/bin/securepc \
    /usr/local/sbin/securepc \
    /usr/local/bin/securepc \
    /sbin/securepc \
    "${TARGET_HOME_EARLY:+${TARGET_HOME_EARLY}/.local/bin/securepc}" \
    "${TARGET_HOME_EARLY:+${TARGET_HOME_EARLY}/.local/bin/securepc-ctl}" \
    "${TARGET_HOME_EARLY:+${TARGET_HOME_EARLY}/bin/securepc}" \
    "${TARGET_HOME_EARLY:+${TARGET_HOME_EARLY}/bin/securepc-ctl}"; do
    [ -n "${legacy_bin}" ] || continue
    if [ -L "${legacy_bin}" ]; then
        rm -f "${legacy_bin}"
    elif [ -f "${legacy_bin}" ] && grep -qE 'securepc\.cli|SecurePC|securepc-ctl' "${legacy_bin}" 2>/dev/null; then
        rm -f "${legacy_bin}"
    fi
done

ln -sf "${DEST_BIN_DIR}/securepc" /usr/local/bin/securepc
if [ -d /usr/sbin ]; then
    ln -sf "${DEST_BIN_DIR}/securepc" /usr/sbin/securepc
fi

# Install default config files without clobbering existing admin customizations
for cf in securepc.conf allowlist-ips.txt allowlist-domains.txt blocklist-ips.txt blocklist-domains.txt ignore-rules.json log-policy.json; do
    if [ ! -f "${CONF_DIR}/${cf}" ]; then
        install -o root -g root -m 0644 "${SRC_ETC_DIR}/${cf}" "${CONF_DIR}/${cf}"
    fi
done

# Non-destructively backfill newly introduced v1.1.0+ settings into existing securepc.conf on upgrades
if [ -f "${CONF_DIR}/securepc.conf" ] && ! grep -qE '^[[:space:]]*BLOCK_PUBLIC_SSH=' "${CONF_DIR}/securepc.conf" 2>/dev/null; then
    cat <<'EOF' >> "${CONF_DIR}/securepc.conf"

# Default-block all outbound SSH connections (TCP port 22 and SSH protocol
# handshakes on non-standard ports) to Public Internet IPs & domains while
# permitting Private RFC1918 LAN SSH (and any explicit /etc/securepc/allowlist-ips.txt).
BLOCK_PUBLIC_SSH="1"
EOF
fi
if [ -f "${CONF_DIR}/securepc.conf" ] && ! grep -qE '^[[:space:]]*DEFAULT_DROP_INBOUND=' "${CONF_DIR}/securepc.conf" 2>/dev/null; then
    cat <<'EOF' >> "${CONF_DIR}/securepc.conf"

# Default-drop all unsolicited Public Internet inbound connections and block
# unused public ports by default (1 = enforce default-drop inbound policy,
# 0 = only drop hard-blocked threat regions).
DEFAULT_DROP_INBOUND="1"
ALLOW_LAN_INBOUND="1"
INBOUND_LAN_TCP_PORTS="22,80,443,3389"
INBOUND_LAN_UDP_PORTS="443"
INBOUND_PUBLIC_TCP_PORTS=""
INBOUND_PUBLIC_UDP_PORTS=""
EOF
fi
if [ -f "${CONF_DIR}/securepc.conf" ] && ! grep -qE '^[[:space:]]*ALLOW_LAN_INBOUND=' "${CONF_DIR}/securepc.conf" 2>/dev/null; then
    cat <<'EOF' >> "${CONF_DIR}/securepc.conf"

# Allow legitimate unicast Private RFC1918 / Link-Local / ULA LAN & local
# container bridge inbound connections (audited in private-lan.log) while
# keeping Public Internet default-dropped (1 = allow all unicast LAN inbound,
# 0 = restrict LAN strictly to INBOUND_LAN_TCP_PORTS / INBOUND_LAN_UDP_PORTS).
ALLOW_LAN_INBOUND="1"
EOF
fi
if [ -f "${CONF_DIR}/securepc.conf" ] && ! grep -qE '^[[:space:]]*BLOCK_PUBLIC_QUIC=' "${CONF_DIR}/securepc.conf" 2>/dev/null; then
    cat <<'EOF' >> "${CONF_DIR}/securepc.conf"

# Block outbound public QUIC / HTTP/3 (UDP/443) with instant ICMP Port Unreachable
# so browsers cleanly fall back to inspected TCP/443 TLS 1.3 (<1ms) and cannot
# bypass synchronous NFQUEUE SNI domain inspection.
BLOCK_PUBLIC_QUIC="1"
ENFORCE_SYSTEM_DNS_ONLY="0"
EOF
fi
if [ -f "${CONF_DIR}/securepc.conf" ] && ! grep -qE '^[[:space:]]*ENABLE_PUBLIC_PORT_TRIPWIRE=' "${CONF_DIR}/securepc.conf" 2>/dev/null; then
    cat <<'EOF' >> "${CONF_DIR}/securepc.conf"

# Outbound Public-Port Tripwire (v3.0.0): immediately blocks & alerts on outbound
# connections to PUBLIC IPs/domains on ports 20,21,22,23,3389,666 while exempting
# and logging private RFC1918/ULA local LAN administrative traffic.
ENABLE_PUBLIC_PORT_TRIPWIRE="1"
PUBLIC_TRIPWIRE_PORTS="20,21,22,23,3389,666"
EOF
fi

if [ -n "${BACKEND_OPT}" ]; then
    sed -i "s/^FIREWALL_BACKEND=.*/FIREWALL_BACKEND=\"${BACKEND_OPT}\"/" "${CONF_DIR}/securepc.conf"
fi
if [ "${BROWSER_POL_OPT}" = "0" ]; then
    sed -i 's/^ENFORCE_BROWSER_POLICIES=.*/ENFORCE_BROWSER_POLICIES="0"/' "${CONF_DIR}/securepc.conf"
fi
if [ "${PUBLIC_SSH_OPT}" = "0" ]; then
    sed -i 's/^BLOCK_PUBLIC_SSH=.*/BLOCK_PUBLIC_SSH="0"/' "${CONF_DIR}/securepc.conf"
fi

# Clean up any legacy root-owned artifacts inside the user's git workspace
rm -f "${SCRIPT_DIR}/rules/.ipt."* "${SCRIPT_DIR}/rules/.ipset."* 2>/dev/null || true
if [ -n "${TARGET_USER}" ]; then
    chown -R "${TARGET_USER}:${TARGET_USER}" "${SCRIPT_DIR}/logs" "${SCRIPT_DIR}/rules" 2>/dev/null || true
fi

echo "==> [3/8] Deploying Worldwide RIR GeoIP & CIDR blocklists to /var/lib/securepc/lists..."
if ls "${SRC_LISTS_DIR}"/*.txt >/dev/null 2>&1; then
    for lf in "${SRC_LISTS_DIR}"/*.txt "${SRC_LISTS_DIR}"/*.tsv "${SRC_LISTS_DIR}"/*.bin "${SRC_LISTS_DIR}"/*.bin.gz "${SRC_LISTS_DIR}"/*.json; do
        [ -f "${lf}" ] && install -o root -g root -m 0644 "${lf}" "${DEST_LISTS_DIR}/$(basename -- "${lf}")"
    done
fi
rm -f "${DEST_LISTS_DIR}"/*.tmp* "${DEST_RULES_DIR}"/.ipt.* "${DEST_RULES_DIR}"/.ipset.* 2>/dev/null || true
# Record final manifest (including shipped static list files) so future updates prune any retired list/runtime files
/usr/bin/python3 -I "${DEST_BIN_DIR}/securepc-update.py" \
    --write-manifest \
    --src-dir "${SCRIPT_DIR}" \
    --install-root "${INSTALL_ROOT}" \
    --lists-dir "${DEST_LISTS_DIR}" >/dev/null 2>&1 || true
if [ ! -s "${DEST_LISTS_DIR}/world-geoip-v4.tsv" ]; then
    echo "    Building Worldwide RIR GeoIP & CIDR blocklists from upstream RIR feeds..."
    /usr/bin/python3 -I "${DEST_BIN_DIR}/build-ip-lists.py" --lists-dir "${DEST_LISTS_DIR}"
fi

echo "==> [4/8] Configuring tamper-protected /var/log/securepc & securepc audit group..."
if ! getent group securepc >/dev/null 2>&1; then
    groupadd -r securepc 2>/dev/null || groupadd securepc 2>/dev/null || addgroup -S securepc 2>/dev/null || true
fi
# Dedicated unprivileged system account for non-root llama.cpp GGUF sandbox (UID != 0, nologin)
if ! id -u securepc-llm >/dev/null 2>&1; then
    useradd -r -M -d /nonexistent -s /usr/sbin/nologin securepc-llm 2>/dev/null \
        || adduser -S -H -D -s /sbin/nologin securepc-llm 2>/dev/null || true
fi
if id -u securepc-llm >/dev/null 2>&1; then
    install -d -o root -g root -m 0755 "${VAR_LIB_DIR}/llm-sandbox"
    install -d -o securepc-llm -g "$(id -gn securepc-llm 2>/dev/null || echo root)" -m 0700 "${VAR_LIB_DIR}/llm-sandbox/cache"
fi
if command -v restorecon >/dev/null 2>&1 && command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null || echo Disabled)" != "Disabled" ]; then
    restorecon -R "${INSTALL_ROOT}" "${VAR_LIB_DIR}" 2>/dev/null || true
fi
LOG_GROUP="root"
if getent group securepc >/dev/null 2>&1; then
    LOG_GROUP="securepc"
elif getent group adm >/dev/null 2>&1; then
    LOG_GROUP="adm"
fi

if [ -n "${TARGET_USER}" ] && [ "${LOG_GROUP}" = "securepc" ]; then
    usermod -aG securepc "${TARGET_USER}" 2>/dev/null || true
fi

install -d -o root -g "${LOG_GROUP}" -m 0750 "${VAR_LOG_DIR}" "${VAR_LIB_DIR}/reports"
for lf in \
    connections.log \
    outbound-internet.log outbound-summary.txt \
    private-lan.log private-lan-summary.txt \
    non-us-traffic.log non-us-summary.txt unread-non-us.log \
    blocked-alerts.log unread-alerts.log \
    iptables-blocked.log iptables-outbound.log \
    securepc-app.log; do
    touch "${VAR_LOG_DIR}/${lf}"
    chown "root:${LOG_GROUP}" "${VAR_LOG_DIR}/${lf}"
    chmod 0640 "${VAR_LOG_DIR}/${lf}"
done

# Grant read-only POSIX ACL to installing admin user & adm group so non-sudo CLI
# inspection works immediately without requiring a logout/re-login, while keeping
# all audit logs strictly non-writable by non-root processes.
if command -v setfacl >/dev/null 2>&1; then
    if [ -n "${TARGET_USER}" ]; then
        setfacl -m "u:${TARGET_USER}:rx" "${VAR_LOG_DIR}" 2>/dev/null || true
        setfacl -d -m "u:${TARGET_USER}:r,g:${LOG_GROUP}:r" "${VAR_LOG_DIR}" 2>/dev/null || true
        setfacl -m "u:${TARGET_USER}:r" "${VAR_LOG_DIR}"/* 2>/dev/null || true
    fi
fi

echo "==> [5/8] Configuring rsyslog routing, logrotate & Console/SSH/Zsh/GUI login hooks..."
if [ -d /etc/rsyslog.d ] && command -v rsyslogd >/dev/null 2>&1; then
    cat <<EOF > /etc/rsyslog.d/10-securepc.conf
# SecurePC Netfilter Log Routing (Modern RainerScript — stops duplicate syslog spam)
if (\$msg contains '[SECUREPC-BLK:') then {
    action(type="omfile" file="/var/log/securepc/iptables-blocked.log" fileOwner="root" fileGroup="${LOG_GROUP}" fileCreateMode="0640")
    stop
}
if (\$msg contains '[SECUREPC-OUT:') then {
    action(type="omfile" file="/var/log/securepc/iptables-outbound.log" fileOwner="root" fileGroup="${LOG_GROUP}" fileCreateMode="0640")
    stop
}
EOF
    chmod 0644 /etc/rsyslog.d/10-securepc.conf
    systemctl restart rsyslog 2>/dev/null || true
fi

if [ -d /etc/logrotate.d ]; then
    _LR_MAX_MB="50"
    _LR_RET_DAYS="90"
    _LR_ROT="14"
    _LR_COMP="1"
    if [ -f "${CONF_DIR}/log-policy.json" ]; then
        eval "$(/usr/bin/python3 -I -c '
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    print(f"_LR_MAX_MB={int(d.get(\"max_size_mb\", 50))}")
    print(f"_LR_RET_DAYS={int(d.get(\"retention_days\", 90))}")
    print(f"_LR_ROT={int(d.get(\"max_rotations\", 14))}")
    print(f"_LR_COMP={1 if d.get(\"compress\", True) else 0}")
except Exception:
    pass
' "${CONF_DIR}/log-policy.json" 2>/dev/null)"
    fi
    cat <<EOF > /etc/logrotate.d/securepc
# Managed by SecurePC Software Log Policy (Default: 50 MB max size, 90-day retention)
/var/log/securepc/*.log /var/log/securepc/*.jsonl {
    daily
    maxsize ${_LR_MAX_MB}M
    maxage ${_LR_RET_DAYS}
    rotate ${_LR_ROT}
    nodateext
$( [ "${_LR_COMP}" = "1" ] && printf "    compress\n" || true )
    missingok
    notifempty
    create 0640 root ${LOG_GROUP}
    sharedscripts
    postrotate
        systemctl kill --kill-who=main -s HUP securepc-monitor.service >/dev/null 2>&1 || pkill -HUP -f securepc-monitor.py >/dev/null 2>&1 || true
        systemctl kill --kill-who=main -s HUP rsyslog.service >/dev/null 2>&1 || true
    endscript
}
EOF
    chmod 0644 /etc/logrotate.d/securepc
fi

# Remove any legacy login hooks from earlier Python-packaged SecurePC versions
rm -f /etc/profile.d/securepc.sh /etc/profile.d/securepc-banner.sh 2>/dev/null || true

# POSIX / Bash / Zsh interactive login banner hook (uses $- instead of PS1 so Kali/Debian Zsh zprofile works)
cat <<EOF > /etc/profile.d/securepc-login-notify.sh
# SecurePC Interactive Login Notification Hook (Console & SSH — Bash, Dash & Zsh safe)
case "\${-:-}" in
    *i*)
        if [ -z "\${SECUREPC_LOGIN_NOTIFIED:-}" ]; then
            SECUREPC_LOGIN_NOTIFIED=1
            export SECUREPC_LOGIN_NOTIFIED
            if [ -x "${DEST_BIN_DIR}/securepc-login-notify.sh" ]; then
                "${DEST_BIN_DIR}/securepc-login-notify.sh"
            fi
        fi
        ;;
esac
EOF
chmod 0644 /etc/profile.d/securepc-login-notify.sh

if [ -n "${TARGET_USER}" ]; then
    TARGET_HOME="$(getent passwd "${TARGET_USER}" | cut -d: -f6 || true)"
    if [ -n "${TARGET_HOME}" ] && [ -d "${TARGET_HOME}/.config" ]; then
        mkdir -p "${TARGET_HOME}/.config/autostart"
        rm -f "${TARGET_HOME}/.config/autostart/securepc-hud.desktop" 2>/dev/null || true
        cat <<EOF > "${TARGET_HOME}/.config/autostart/securepc-login-alert.desktop"
[Desktop Entry]
Type=Application
Name=SecurePC Firewall Login Alert
Comment=Notifies user of blocked traffic (Public SSH, CN, RU, IR, Middle East, DoH) and flagged Non-US destinations
Exec=${DEST_BIN_DIR}/securepc-gui-notify.sh
Icon=${DEST_WEB_DIR}/shield-icon.png
Terminal=false
Hidden=false
X-GNOME-Autostart-enabled=true
EOF
        chown "${TARGET_USER}:${TARGET_USER}" "${TARGET_HOME}/.config/autostart" "${TARGET_HOME}/.config/autostart/securepc-login-alert.desktop" 2>/dev/null || true
        cat <<EOF > "${TARGET_HOME}/.config/autostart/securepc-tray.desktop"
[Desktop Entry]
Type=Application
Name=SecurePC System Tray Shield
Comment=Live SecurePC firewall shield in the system tray with offline forensic console launcher
Exec=/usr/bin/python3 ${DEST_BIN_DIR}/securepc-tray.py
Icon=${DEST_WEB_DIR}/shield-icon.png
Terminal=false
Hidden=false
X-GNOME-Autostart-enabled=true
EOF
        chown "${TARGET_USER}:${TARGET_USER}" "${TARGET_HOME}/.config/autostart/securepc-tray.desktop" 2>/dev/null || true
    fi
fi

echo "==> [6/8] Enforcing OS-level browser DNS-over-HTTPS (DoH) & ECH anti-bypass policies..."
# shellcheck disable=SC1091
. "${DEST_BIN_DIR}/securepc-lib.sh"
securepc_resolve_paths "${DEST_BIN_DIR}"
securepc_load_conf
if [ "${ENFORCE_BROWSER_POLICIES:-1}" = "1" ]; then
    /usr/bin/python3 -I "${DEST_BIN_DIR}/securepc-browser-policy.py" apply
else
    echo "    Skipped browser policy installation (ENFORCE_BROWSER_POLICIES=0)."
fi

echo "==> [7/8] Installing hardened systemd units (boot-time firewall, daemon & weekly GeoIP updater)..."
if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
    for legacy_unit in securepc.service securepc-daemon.service securepc-hud.service; do
        if [ -f "/etc/systemd/system/${legacy_unit}" ]; then
            systemctl stop "${legacy_unit}" 2>/dev/null || true
            systemctl disable "${legacy_unit}" 2>/dev/null || true
            rm -f "/etc/systemd/system/${legacy_unit}"
        fi
    done

    cat <<EOF > /etc/systemd/system/securepc-firewall.service
[Unit]
Description=SecurePC Early-Boot Netfilter/nftables Geo-Firewall & Anti-DoH Profile
DefaultDependencies=no
After=local-fs.target systemd-modules-load.service
Before=network-pre.target shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${DEST_BIN_DIR}/enable-securepc-firewall.sh --quiet
ExecReload=${DEST_BIN_DIR}/enable-securepc-firewall.sh --quiet
ExecStop=${DEST_BIN_DIR}/disable-securepc-firewall.sh --quiet --destroy-sets

[Install]
WantedBy=multi-user.target
EOF

    cat <<EOF > /etc/systemd/system/securepc-monitor.service
[Unit]
Description=SecurePC Network Attribution, Synchronous NFQUEUE DPI & OpenSSL X.509 Daemon
After=securepc-firewall.service network-online.target rsyslog.service
Requires=securepc-firewall.service
Wants=network-online.target

[Service]
Type=simple
User=root
Group=${LOG_GROUP}
RuntimeDirectory=securepc
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=yes
ExecStart=/usr/bin/python3 -I -u ${DEST_BIN_DIR}/securepc-monitor.py
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=2
PrivateTmp=yes
ProtectSystem=full
ReadWritePaths=/etc/securepc /etc/sysctl.d /etc/ssh/sshd_config.d /var/lib/securepc /var/log/securepc
ProtectHome=read-only
UMask=0027
MemoryHigh=4G
MemoryMax=8G
TasksMax=512
LimitNOFILE=4096
OOMScoreAdjust=-500

[Install]
WantedBy=multi-user.target
EOF

    cat <<EOF > /etc/systemd/system/securepc-access-engine.service
[Unit]
Description=SecurePC Multi-Engine Access Topology & Authentication Analytics Sidecar
After=local-fs.target securepc-monitor.service
Wants=securepc-monitor.service

[Service]
Type=simple
User=root
Group=${LOG_GROUP}
RuntimeDirectory=securepc
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=yes
ExecStart=/usr/bin/python3 -I -u ${DEST_BIN_DIR}/securepc-access-engine.py
Restart=always
RestartSec=4
Nice=15
CPUSchedulingPolicy=batch
IOSchedulingClass=best-effort
IOSchedulingPriority=7
CPUQuota=15%
MemoryHigh=96M
MemoryMax=128M
TasksMax=32
PrivateTmp=yes
ProtectSystem=full
ProtectHome=read-only
NoNewPrivileges=true
RestrictAddressFamilies=AF_UNIX AF_NETLINK
IPAddressDeny=any
ReadWritePaths=/var/lib/securepc /var/log/securepc /run/securepc

[Install]
WantedBy=multi-user.target
EOF

    cat <<EOF > /etc/systemd/system/securepc-geoip-update.service
[Unit]
Description=SecurePC Automatic Worldwide RIR GeoIP & ASN Blocklist Refresh
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=root
ExecStart=/usr/bin/python3 -I ${DEST_BIN_DIR}/build-ip-lists.py --lists-dir ${DEST_LISTS_DIR}
ExecStartPost=${DEST_BIN_DIR}/enable-securepc-firewall.sh --quiet
ExecStartPost=-/bin/systemctl kill --kill-who=main -s HUP securepc-monitor.service
EOF

    cat <<EOF > /etc/systemd/system/securepc-geoip-update.timer
[Unit]
Description=Weekly Refresh of SecurePC Worldwide RIR GeoIP & Blocklist Tables

[Timer]
OnCalendar=weekly
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
EOF

    chmod 0644 \
        /etc/systemd/system/securepc-firewall.service \
        /etc/systemd/system/securepc-monitor.service \
        /etc/systemd/system/securepc-access-engine.service \
        /etc/systemd/system/securepc-geoip-update.service \
        /etc/systemd/system/securepc-geoip-update.timer

    if [ -d /etc/tmpfiles.d ]; then  # SECUREPC_UPDATER_IPC_PATCH_V12
        printf 'd /run/securepc 0750 root %s -\n' "${LOG_GROUP}" > /etc/tmpfiles.d/securepc.conf
        chmod 0644 /etc/tmpfiles.d/securepc.conf
    fi
    systemctl daemon-reload
    systemctl enable securepc-firewall.service securepc-monitor.service securepc-access-engine.service securepc-geoip-update.timer
fi

echo "==> [8/8] Activating SecurePC firewall profile, starting daemon & verifying installation..."
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    "${DEST_BIN_DIR}/enable-securepc-firewall.sh"
    systemctl start securepc-firewall.service
    systemctl restart securepc-monitor.service
    systemctl restart securepc-access-engine.service
    systemctl start securepc-geoip-update.timer
    if [ -d /run/securepc ]; then
        chown "root:${LOG_GROUP}" /run/securepc 2>/dev/null || true
        chmod 0750 /run/securepc 2>/dev/null || true
    fi

    _w=0
    while [ "${_w}" -lt 225 ]; do
        if [ -S /run/securepc/control.sock ] && /usr/bin/python3 -I -c 'import socket; s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(1.0); s.connect("/run/securepc/control.sock"); s.close()' 2>/dev/null; then
            break
        fi
        sleep 0.2
        _w=$((_w + 1))
    done
    sleep 0.5
    echo ""
    /usr/local/bin/securepc doctor || true

    # Hot-restart active user tray & console processes AFTER doctor completes right as install.sh exits:
    # - Tray & X11 _NET_WM_ICON update immediately (with stdin/stdout/stderr=DEVNULL & close_fds=True so pipes close).
    # - Console HTTP server swaps 2.5s AFTER install.sh exits 0 so POST /api/v1/action returns HTTP 200 OK cleanly first!
    /usr/bin/python3 -I - <<'PY_HOT' >/dev/null 2>&1 || true
import os, pwd, signal, subprocess, time

DEST_BIN = "/usr/local/lib/securepc/bin"

def read_proc_env(pid: int) -> dict:
    env = {}
    try:
        raw = open(f"/proc/{pid}/environ", "rb").read()
        for item in raw.split(b"\x00"):
            if b"=" in item:
                k, v = item.split(b"=", 1)
                env[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace")
    except Exception:
        pass
    return env

def spawn_as_user(pw, argv, extra_env=None):
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": pw.pw_dir,
        "USER": pw.pw_name,
        "LOGNAME": pw.pw_name,
    }
    if extra_env:
        env.update(extra_env)
    def _demote():
        os.initgroups(pw.pw_name, pw.pw_gid)
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)
    return subprocess.Popen(
        argv,
        env=env,
        cwd=pw.pw_dir,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        start_new_session=True,
        preexec_fn=_demote,
    )

console_owners = {}
tray_sessions = {}

for entry in os.listdir("/proc"):
    if not entry.isdigit():
        continue
    pid = int(entry)
    if pid == os.getpid():
        continue
    try:
        st = os.stat(f"/proc/{pid}")
        if st.st_uid == 0:
            continue
        cmd = open(f"/proc/{pid}/cmdline", "rb").read().decode("utf-8", "replace").replace("\x00", " ")
    except Exception:
        continue
    if "securepc-console.py" in cmd:
        console_owners.setdefault(st.st_uid, []).append(pid)
    elif "securepc-tray.py" in cmd and "--open" not in cmd:
        penv = read_proc_env(pid)
        tray_sessions.setdefault(st.st_uid, {"pids": [], "env": penv})["pids"].append(pid)

# 1. Restart running securepc-tray.py instances immediately (dropped directly to user UID)
for uid, info in tray_sessions.items():
    try:
        pw = pwd.getpwuid(uid)
    except KeyError:
        continue
    for pid in info["pids"]:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    time.sleep(0.3)
    penv = info["env"]
    gui_env = {k: penv[k] for k in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "XDG_CURRENT_DESKTOP") if penv.get(k)}
    if gui_env:
        spawn_as_user(pw, ["/usr/bin/python3", os.path.join(DEST_BIN, "securepc-tray.py")], gui_env)
        p_ic = spawn_as_user(pw, ["/usr/bin/python3", "-I", os.path.join(DEST_BIN, "securepc_x11_icon.py")], gui_env)
        try:
            p_ic.wait(timeout=3.0)
        except Exception:
            pass

# 2. Schedule detached 2.5s post-exit swap of securepc-console.py so HTTP 200 OK reaches browser first!
for uid, pids in console_owners.items():
    try:
        pw = pwd.getpwuid(uid)
    except KeyError:
        continue
    port = "18443"
    pf = os.path.join(pw.pw_dir, ".cache", "securepc", "console.port")
    if os.path.isfile(pf):
        try:
            p_cand = open(pf, "r", encoding="utf-8").read().strip()
            if p_cand.isdigit():
                port = p_cand
        except Exception:
            pass
    pid_list_repr = repr(pids)
    delayed_code = (
        f"import os, signal, subprocess, time; "
        f"time.sleep(2.2); "
        f"pids={pid_list_repr}; "
        f"[os.kill(p, signal.SIGTERM) for p in pids if os.path.exists(f'/proc/{{p}}')]; "
        f"[(time.sleep(0.1)) for _ in range(25) if any(os.path.exists(f'/proc/{{p}}') for p in pids)]; "
        f"[os.kill(p, signal.SIGKILL) for p in pids if os.path.exists(f'/proc/{{p}}')]; "
        f"time.sleep(0.15); "
        f"subprocess.Popen(['/usr/bin/python3', '-I', {os.path.join(DEST_BIN, 'securepc-console.py')!r}, '--port', {port!r}], "
        f"stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)"
    )
    spawn_as_user(pw, ["/usr/bin/python3", "-I", "-c", delayed_code])
PY_HOT
else
    # Non-systemd init fallback (Alpine OpenRC / Gentoo OpenRC / SysVinit / container)
    mkdir -p /run/securepc
    chown "root:${LOG_GROUP}" /run/securepc 2>/dev/null || true
    chmod 0750 /run/securepc
    "${DEST_BIN_DIR}/enable-securepc-firewall.sh"
    pkill -f "/usr/local/lib/securepc/bin/securepc-monitor.py" 2>/dev/null || true
    pkill -f "/usr/local/lib/securepc/bin/securepc-access-engine.py" 2>/dev/null || true
    nohup /usr/bin/python3 -I -u "${DEST_BIN_DIR}/securepc-monitor.py" >/dev/null 2>&1 &
    nohup /usr/bin/python3 -I -u "${DEST_BIN_DIR}/securepc-access-engine.py" >/dev/null 2>&1 &
fi

echo ""
echo "SecurePC installation complete."
echo "Run 'securepc status', 'securepc doctor', or 'securepc banner' to inspect."
