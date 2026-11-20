#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 1. Auto-load admin-openrc.sh if OS_AUTH_URL is not exported
if [[ -z "${OS_AUTH_URL:-}" ]]; then
    for rc_file in \
        "/etc/kolla/admin-openrc.sh" \
        "$HOME/admin-openrc.sh" \
        "$SCRIPT_DIR/admin-openrc.sh"; do
        if [[ -f "$rc_file" ]]; then
            # shellcheck disable=SC1090
            source "$rc_file"
            break
        fi
    done
fi

if [[ -z "${OS_AUTH_URL:-}" ]]; then
    echo "[ERROR] OS_AUTH_URL is not set." >&2
    echo "Run 'source /etc/kolla/admin-openrc.sh' before executing this tool." >&2
    exit 1
fi

# 2. Tier 1: Host python3 with openstacksdk
if command -v python3 >/dev/null 2>&1 && python3 -c "import openstack" >/dev/null 2>&1; then
    exec python3 "$SCRIPT_DIR/main.py" "$@"
fi

# 3. Tier 2: Borrow Python interpreter from host 'openstack' CLI
if command -v openstack >/dev/null 2>&1; then
    OS_CLI_BIN="$(command -v openstack)"
    SHEBANG_PY="$(head -n 1 "$OS_CLI_BIN" | sed 's/^#!//' | awk '{print $1}')"
    if [[ -x "$SHEBANG_PY" ]] && "$SHEBANG_PY" -c "import openstack" >/dev/null 2>&1; then
        exec "$SHEBANG_PY" "$SCRIPT_DIR/main.py" "$@"
    fi
fi

# 4. Tier 3: Execute inside running 'kolla_toolbox' container (zero host install)
CONTAINER_CLI=""
if command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "kolla_toolbox"; then
    CONTAINER_CLI="docker"
elif command -v podman >/dev/null 2>&1 && podman ps --format '{{.Names}}' 2>/dev/null | grep -qx "kolla_toolbox"; then
    CONTAINER_CLI="podman"
fi

if [[ -z "$CONTAINER_CLI" ]]; then
    echo "[ERROR] openstacksdk not found on host and 'kolla_toolbox' container is not running." >&2
    echo "Hint: Run on a controller/deploy node with docker/podman permissions (e.g., sudo -E ./tool.sh ...)." >&2
    exit 1
fi

CONT_PY="$($CONTAINER_CLI exec kolla_toolbox bash -c '
    for py in /var/lib/kolla/venv/bin/python3 /usr/bin/python3 python3; do
        if command -v "$py" >/dev/null 2>&1 && "$py" -c "import openstack" >/dev/null 2>&1; then
            echo "$py"
            exit 0
        fi
    done
')"

if [[ -z "$CONT_PY" ]]; then
    echo "[ERROR] Container 'kolla_toolbox' does not have python openstacksdk available." >&2
    exit 1
fi

# Isolated temp workspace per invocation (prevents race condition under concurrent runs)
RUN_DIR="/tmp/.os_topo_${$}_$(date +%s)"
cleanup() {
    "$CONTAINER_CLI" exec kolla_toolbox rm -rf "$RUN_DIR" >/dev/null 2>&1 || true
}
trap cleanup EXIT

tar -C "$SCRIPT_DIR" -cf - main.py src | \
    "$CONTAINER_CLI" exec -i kolla_toolbox "$CONT_PY" -c \
    "import os, sys, tarfile; d=sys.argv[1]; os.makedirs(d, exist_ok=True); tarfile.open(fileobj=sys.stdin.buffer, mode='r|').extractall(d)" "$RUN_DIR"

# Pass OS_* variables by name (prevents leaking secrets in process args)
ENV_ARGS=()
while IFS= read -r var_name; do
    ENV_ARGS+=("-e" "$var_name")
done < <(compgen -e | grep '^OS_')

"$CONTAINER_CLI" exec "${ENV_ARGS[@]}" kolla_toolbox "$CONT_PY" "$RUN_DIR/main.py" "$@"
