#!/bin/sh
# ==============================================================================
# SecurePC — Install Automated Pre-Commit & Pre-Push OPSEC Sanitization Hooks
# Author:  CROW Innovations (https://crowinnovations.com)
# License: GNU General Public License v3.0 (GPL-3.0)
# ==============================================================================
set -eu

REPO_ROOT="$(git rev-parse --show-toplevel)"
HOOKS_DIR="$(git rev-parse --git-path hooks)"
mkdir -p "${HOOKS_DIR}"

chmod 0755 "${REPO_ROOT}/scripts/opsec-sanitize-hook.py"

cat <<'EOF' > "${HOOKS_DIR}/pre-commit"
#!/bin/sh
set -eu
REPO_ROOT="$(git rev-parse --show-toplevel)"
exec /usr/bin/env python3 "${REPO_ROOT}/scripts/opsec-sanitize-hook.py" --mode pre-commit --auto-sanitize
EOF

cat <<'EOF' > "${HOOKS_DIR}/pre-push"
#!/bin/sh
set -eu
REPO_ROOT="$(git rev-parse --show-toplevel)"
exec /usr/bin/env python3 "${REPO_ROOT}/scripts/opsec-sanitize-hook.py" --mode pre-push
EOF

chmod 0755 "${HOOKS_DIR}/pre-commit" "${HOOKS_DIR}/pre-push"
echo "[+] Installed active SecurePC OPSEC hooks:"
echo "    - ${HOOKS_DIR}/pre-commit (auto-strips image EXIF/PNG chunks & blocks PII/LAN/secrets)"
echo "    - ${HOOKS_DIR}/pre-push   (full tracked tree + commit message/author email OPSEC gate)"
