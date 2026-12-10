#!/bin/sh
# ==============================================================================
# SecurePC — Official CROW Innovations CLI & Login Intro Banner (POSIX sh)
# Author:  CROW Innovations (https://CROWinnovations.com)
# License: GNU General Public License v3.0 (GPL-3.0)
# GitHub:  https://github.com/CROWInnovations/SecurePC
# ==============================================================================

print_securepc_banner() {
    if [ -n "${NO_COLOR:-}" ]; then
        SPC_BDR=""
        SPC_CROW=""
        SPC_WORD=""
        SPC_SUB=""
        SPC_DESC=""
        SPC_LBL=""
        SPC_LNK=""
        SPC_DIM=""
        SPC_RST=""
    else
        SPC_BDR='\033[1;36m'
        SPC_CROW='\033[1;37m'
        SPC_WORD='\033[1;97m'
        SPC_SUB='\033[1;32m'
        SPC_DESC='\033[0;37m'
        SPC_LBL='\033[1;33m'
        SPC_LNK='\033[1;36m'
        SPC_DIM='\033[2;37m'
        SPC_RST='\033[0m'
    fi

    _spc_ver="${SECUREPC_VERSION:-2.4.1}"
    _spc_cols=100
    if [ -n "${SECUREPC_BANNER_WIDTH:-}" ]; then
        _spc_cols="${SECUREPC_BANNER_WIDTH:-100}"
    elif [ -t 1 ] && command -v tput >/dev/null 2>&1; then
        _tcols="$(tput cols 2>/dev/null || echo 100)"
        case "${_tcols}" in
            ''|*[!0-9]*) _spc_cols=100 ;;
            *)
                if [ "${_tcols}" -lt 100 ]; then
                    _spc_cols="${_tcols}"
                fi
                ;;
        esac
    fi

    _spc_rule="===================================================================================================="
    if [ "${_spc_cols}" -lt 100 ] && [ "${_spc_cols}" -ge 48 ]; then
        _spc_rule="$(printf '%*s' "${_spc_cols}" '' | tr ' ' '=')"
    fi

    printf "\n${SPC_BDR}%s${SPC_RST}\n" "${_spc_rule}"

    if [ "${_spc_cols}" -ge 94 ]; then
        _lm="  "
        _gp="        "
        _sg="        "
    elif [ "${_spc_cols}" -ge 80 ]; then
        _lm=""
        _gp="  "
        _sg="  "
    else
        _lm=""
        _gp=""
        _sg=""
    fi

    if [ "${_spc_cols}" -ge 80 ]; then
        printf "%s${SPC_CROW}.=+:.                      .:+=.${SPC_RST}%s${SPC_WORD} ____                             ____   ____ ${SPC_RST}\n" "${_lm}" "${_gp}"
        printf "%s${SPC_CROW}.=##**++=-            -=+***##= ${SPC_RST}%s${SPC_WORD}/ ___|  ___  ___ _   _ _ __ ___  |  _ \\ / ___|${SPC_RST}\n" "${_lm}" "${_gp}"
        printf "%s${SPC_CROW}  -###%%#*+%%*  =%%%%- .*%%+*#####-  ${SPC_RST}%s${SPC_WORD}\\___ \\ / _ \\/ __| | | | '__/ _ \\ | |_) | |    ${SPC_RST}\n" "${_lm}" "${_gp}"
        printf "%s${SPC_CROW}   .=++#%%%%***-#@@*:*#*%%%%#*+=.   ${SPC_RST}%s${SPC_WORD} ___) |  __/ (__| |_| | | |  __/ |  __/| |___ ${SPC_RST}\n" "${_lm}" "${_gp}"
        printf "%s${SPC_CROW}     =+**###*#*##*#*###**+=     ${SPC_RST}%s${SPC_WORD}|____/ \\___|\\___|\\__,_|_|  \\___| |_|    \\____|${SPC_RST}\n" "${_lm}" "${_gp}"
        printf "%s${SPC_CROW}       .-+*#%%***#**%%#*+-.       ${SPC_RST}\n" "${_lm}"
        printf "%s${SPC_CROW}            .#%%%%#%%#.            ${SPC_RST}\n" "${_lm}"
        printf "%s${SPC_CROW}           :+**%%%%**+:           ${SPC_RST}%s${SPC_SUB}Autonomous Linux Defense & PQC Forensic Suite${SPC_RST}\n" "${_lm}" "${_sg}"
        printf "%s${SPC_CROW}              :++:              ${SPC_RST}%s${SPC_DIM}---------------------------------------------${SPC_RST}\n" "${_lm}" "${_sg}"
    else
        printf "  ${SPC_WORD} ____                             ____   ____ ${SPC_RST}\n"
        printf "  ${SPC_WORD}/ ___|  ___  ___ _   _ _ __ ___  |  _ \\ / ___|${SPC_RST}\n"
        printf "  ${SPC_WORD}\\___ \\ / _ \\/ __| | | | '__/ _ \\ | |_) | |    ${SPC_RST}\n"
        printf "  ${SPC_WORD} ___) |  __/ (__| |_| | | |  __/ |  __/| |___ ${SPC_RST}\n"
        printf "  ${SPC_WORD}|____/ \\___|\\___|\\__,_|_|  \\___| |_|    \\____|${SPC_RST}\n"
        printf "  ${SPC_SUB}Autonomous Linux Defense & PQC Forensic Suite${SPC_RST}\n"
    fi

    printf "\n"
    if [ "${_spc_cols}" -ge 94 ]; then
        printf "${SPC_DESC}      SecurePC is a self-aware Linux kernel firewall, local network telemetry, deep forensics,${SPC_RST}\n"
        printf "${SPC_DESC}      and self-healing hardening suite secured with NIST FIPS 203/204/205 & NSA CNSA 2.0 PQC.${SPC_RST}\n"
    else
        printf "${SPC_DESC}  Self-aware Linux kernel firewall, LAN telemetry, deep forensics & hardening${SPC_RST}\n"
        printf "${SPC_DESC}  secured with NIST FIPS 203/204/205 & NSA CNSA 2.0 Post-Quantum Cryptography.${SPC_RST}\n"
    fi
    printf "\n"
    printf "  ${SPC_LBL}Version:${SPC_RST}      ${SPC_WORD}v%s${SPC_RST}  ${SPC_DIM}|  PQC: ML-KEM-1024 + X448 · ML-DSA-87 + SLH-DSA-256f${SPC_RST}\n" "${_spc_ver}"
    printf "  ${SPC_LBL}Developed by:${SPC_RST} ${SPC_LNK}https://CROWinnovations.com${SPC_RST}  ${SPC_DIM}(Copyright (C) 2026 CROW Innovations)${SPC_RST}\n"
    printf "  ${SPC_LBL}Repository:${SPC_RST}   ${SPC_LNK}https://github.com/CROWInnovations/SecurePC${SPC_RST}\n"
    printf "  ${SPC_LBL}License:${SPC_RST}      ${SPC_DESC}GNU General Public License v3.0 (GPL-3.0)${SPC_RST}  ${SPC_DIM}|  Provided \"AS IS\"${SPC_RST}\n"
    printf "${SPC_BDR}%s${SPC_RST}\n" "${_spc_rule}"
}

# Execute directly only when invoked as a standalone script (not sourced)
case "${0##*/}" in
    securepc-banner.sh)
        print_securepc_banner
        ;;
esac
