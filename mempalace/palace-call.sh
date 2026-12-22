#!/usr/bin/env bash
# One-shot MemPalace helper for the host /palace/* endpoints (run inside a
# locked-down container as mcp-palace) and for local development.
#
# Wraps palace_call.py with the same venv-resolution logic as
# mempalace-mcp.sh so the script works both on the host (developer machine)
# and inside the agent container image.
#
# Reads a JSON request on stdin, writes a JSON response on stdout.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

_load_env() {
    # Read literally, never `source`d: a `$`, a backtick or a `;` in a password
    # is data, and a credentials file must not be able to run code. Same rules
    # as Talahon's own .env reader (talon_core::env::parse_env): optional
    # `export`, single or double quotes, ` # comment` after an unquoted value.
    local _le_line _le_key _le_raw _le_value _le_quote
    while IFS= read -r _le_line || [[ -n "$_le_line" ]]; do
        _le_line="${_le_line%$'\r'}"
        [[ "$_le_line" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*=(.*)$ ]] || continue
        _le_key="${BASH_REMATCH[2]}"
        _le_raw="${BASH_REMATCH[3]}"
        _le_value="${_le_raw#"${_le_raw%%[![:space:]]*}"}"
        _le_quote="${_le_value:0:1}"
        if [[ "$_le_quote" == '"' || "$_le_quote" == "'" ]] && [[ "${_le_value:1}" == *"$_le_quote"* ]]; then
            _le_value="${_le_value:1}"
            _le_value="${_le_value%%"$_le_quote"*}"
        else
            # A comment starts at the first `#` that follows whitespace, so
            # `a#b` and a value that begins with `#` keep their `#`.
            _le_value="${_le_raw%%[[:space:]]#*}"
            _le_value="${_le_value#"${_le_value%%[![:space:]]*}"}"
            _le_value="${_le_value%"${_le_value##*[![:space:]]}"}"
        fi
        export "$_le_key=$_le_value"
    done < "$1"
}

if [[ -r "$SCRIPT_DIR/.env" ]]; then
    _load_env "$SCRIPT_DIR/.env"
fi

PALACE_PATH="${MEMPALACE_PALACE_PATH:-$SCRIPT_DIR/../mempalace-data/palace}"
export MEMPALACE_PALACE_PATH="$PALACE_PATH"

LOCAL_PYTHON="$SCRIPT_DIR/.venv/bin/python3"
SYSTEM_PYTHON="/opt/mempalace/bin/python3"

_is_native_exec() {
    local bin="$1"
    [[ -x "$bin" ]] || return 1
    if [[ "$(uname -s)" == "Linux" ]]; then
        local magic
        magic=$(head -c 4 "$bin" 2>/dev/null | od -An -tx1 | tr -d ' \n')
        [[ "$magic" == "7f454c46" ]] || return 1
    fi
    return 0
}

if _is_native_exec "$LOCAL_PYTHON"; then
    PYTHON="$LOCAL_PYTHON"
elif [[ -x "$SYSTEM_PYTHON" ]]; then
    PYTHON="$SYSTEM_PYTHON"
else
    echo '{"error": "python3 not found — run mempalace/setup.sh"}' >&2
    exit 1
fi

# Search needs chromadb's embedding model. chromadb looks for it under $HOME,
# which is an empty tmpfs in a container, and otherwise downloads it, which
# the agent network does not allow (every search then timed out). The image
# carries the model; link it to where chromadb looks.
MODEL_DIR="/opt/mempalace-model/all-MiniLM-L6-v2"
MODEL_LINK="${HOME:-/nonexistent}/.cache/chroma/onnx_models/all-MiniLM-L6-v2"
if [[ -d "$MODEL_DIR" && ! -e "$MODEL_LINK" ]]; then
    { mkdir -p "$(dirname "$MODEL_LINK")" && ln -s "$MODEL_DIR" "$MODEL_LINK"; } 2>/dev/null ||
        echo "[mempalace] cannot link the embedding model below \$HOME; search will fail offline" >&2
fi

exec "$PYTHON" "$SCRIPT_DIR/palace_call.py"
