#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: install-mac.sh [options]

Install mac-agentd to ~/.local/bin/mac-agentd, initialize ~/.config/mac-agent/daemon.json
if missing, register the Aqua LaunchAgent, and run mac-agentd doctor.

Options:
  --bin <path>             Path to mac-agentd binary (defaults to matching arch binary nearby)
  --listen <addr>          Listen address passed to `mac-agentd init` (default: 0.0.0.0:7820)
  --tls                    Enable self-signed TLS during `mac-agentd init`
  --no-auth                Disable Bearer token auth during `mac-agentd init` (trusted LAN/loopback only)
  --extra-hosts <list>     Comma-separated SAN hosts/IPs passed to `mac-agentd init`
  --sign-identity <name>   Optional codesign identity to sign mac-agentd before atomic install
  -h, --help               Show this help message
EOF
}

BIN_OVERRIDE=""
LISTEN_ADDR=""
EXTRA_HOSTS=""
SIGN_IDENTITY=""
ENABLE_TLS=0
NO_AUTH=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin)
      [[ $# -ge 2 ]] || { echo "error: --bin requires a value" >&2; exit 2; }
      BIN_OVERRIDE="$2"
      shift 2
      ;;
    --bin=*)
      BIN_OVERRIDE="${1#--bin=}"
      shift
      ;;
    --listen)
      [[ $# -ge 2 ]] || { echo "error: --listen requires a value" >&2; exit 2; }
      LISTEN_ADDR="$2"
      shift 2
      ;;
    --listen=*)
      LISTEN_ADDR="${1#--listen=}"
      shift
      ;;
    --extra-hosts)
      [[ $# -ge 2 ]] || { echo "error: --extra-hosts requires a value" >&2; exit 2; }
      EXTRA_HOSTS="$2"
      shift 2
      ;;
    --extra-hosts=*)
      EXTRA_HOSTS="${1#--extra-hosts=}"
      shift
      ;;
    --sign-identity)
      [[ $# -ge 2 && -n "$2" ]] || { echo "error: --sign-identity requires a non-empty value" >&2; exit 2; }
      SIGN_IDENTITY="$2"
      shift 2
      ;;
    --sign-identity=*)
      SIGN_IDENTITY="${1#--sign-identity=}"
      [[ -n "${SIGN_IDENTITY}" ]] || { echo "error: --sign-identity requires a non-empty value" >&2; exit 2; }
      shift
      ;;
    --tls)
      ENABLE_TLS=1
      shift
      ;;
    --no-auth)
      NO_AUTH=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

OS_NAME="$(uname -s)"
if [[ "${OS_NAME}" != "Darwin" ]]; then
  echo "error: install-mac.sh must run on macOS (detected ${OS_NAME})" >&2
  exit 1
fi

ARCH="$(uname -m)"
case "${ARCH}" in
  arm64)
    ARCH_BIN="mac-agentd-darwin-arm64"
    ;;
  x86_64)
    ARCH_BIN="mac-agentd-darwin-amd64"
    ;;
  *)
    echo "error: unsupported macOS architecture: ${ARCH} (expected arm64 or x86_64)" >&2
    exit 1
    ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SRC_BIN=""
if [[ -n "${BIN_OVERRIDE}" ]]; then
  if [[ ! -f "${BIN_OVERRIDE}" ]]; then
    echo "error: specified binary not found: ${BIN_OVERRIDE}" >&2
    exit 1
  fi
  SRC_BIN="${BIN_OVERRIDE}"
else
  for candidate in \
    "${SCRIPT_DIR}/${ARCH_BIN}" \
    "${SCRIPT_DIR}/../dist/${ARCH_BIN}" \
    "./${ARCH_BIN}" \
    "${SCRIPT_DIR}/mac-agentd" \
    "./mac-agentd"
  do
    if [[ -f "${candidate}" ]]; then
      SRC_BIN="${candidate}"
      break
    fi
  done
fi

if [[ -z "${SRC_BIN}" ]]; then
  echo "error: could not locate ${ARCH_BIN}. Place it beside install-mac.sh or pass --bin <path>." >&2
  exit 1
fi

INSTALL_DIR="${HOME}/.local/bin"
TARGET_BIN="${INSTALL_DIR}/mac-agentd"
CONFIG_PATH="${HOME}/.config/mac-agent/daemon.json"

mkdir -p "${INSTALL_DIR}"
if [[ -z "${SIGN_IDENTITY}" && -e "${TARGET_BIN}" && "${SRC_BIN}" -ef "${TARGET_BIN}" ]]; then
  chmod 0755 "${TARGET_BIN}"
  echo "Binary already in place at ${TARGET_BIN} (arch=${ARCH})"
else
  STAGE_DIR="$(mktemp -d "${INSTALL_DIR}/.mac-agentd.stage.XXXXXX")"
  cleanup_stage() {
    if [[ -n "${STAGE_DIR:-}" ]]; then
      rm -rf "${STAGE_DIR}"
    fi
  }
  trap cleanup_stage EXIT
  STAGE_BIN="${STAGE_DIR}/mac-agentd"
  cp "${SRC_BIN}" "${STAGE_BIN}"
  chmod 0755 "${STAGE_BIN}"
  if [[ -n "${SIGN_IDENTITY}" ]]; then
    echo "Codesigning ${STAGE_BIN} with identity '${SIGN_IDENTITY}'..."
    codesign --force --identifier "com.macagent.daemon" --sign "${SIGN_IDENTITY}" "${STAGE_BIN}"
  fi
  mv -f "${STAGE_BIN}" "${TARGET_BIN}"
  rm -rf "${STAGE_DIR}"
  STAGE_DIR=""
  trap - EXIT
  echo "Installed ${TARGET_BIN} (arch=${ARCH})"
fi

if [[ ! -f "${CONFIG_PATH}" ]]; then
  INIT_ARGS=()
  if [[ -n "${LISTEN_ADDR}" ]]; then
    INIT_ARGS+=(--listen "${LISTEN_ADDR}")
  fi
  if [[ "${ENABLE_TLS}" -eq 1 ]]; then
    INIT_ARGS+=(--tls)
  fi
  if [[ "${NO_AUTH}" -eq 1 ]]; then
    INIT_ARGS+=(--no-auth)
  fi
  if [[ -n "${EXTRA_HOSTS}" ]]; then
    INIT_ARGS+=(--extra-hosts "${EXTRA_HOSTS}")
  fi
  if [[ -n "${SIGN_IDENTITY}" ]]; then
    INIT_ARGS+=(--codesign-identity "${SIGN_IDENTITY}")
  fi
  if [[ ${#INIT_ARGS[@]} -gt 0 ]]; then
    "${TARGET_BIN}" init "${INIT_ARGS[@]}"
  else
    "${TARGET_BIN}" init
  fi
else
  echo "Preserving existing config at ${CONFIG_PATH}."
  if [[ "${ENABLE_TLS}" -eq 1 || "${NO_AUTH}" -eq 1 || -n "${LISTEN_ADDR}" || -n "${EXTRA_HOSTS}" || -n "${SIGN_IDENTITY}" ]]; then
    echo "Note: --tls/--no-auth/--listen/--extra-hosts/--codesign-identity (from --sign-identity) are only applied when initializing a new config (run '${TARGET_BIN} init --force ...' to regenerate)."
  fi
fi

"${TARGET_BIN}" install-service
"${TARGET_BIN}" doctor

echo
echo "Setup complete."
if [[ ":${PATH:-}:" != *":${INSTALL_DIR}:"* ]]; then
  echo "Tip: add ${INSTALL_DIR} to your PATH (e.g. export PATH=\"\$HOME/.local/bin:\$PATH\")."
fi
echo "Reminder: keep the Mac on AC power and ensure AC sleep is disabled ('sudo pmset -c sleep 0') for lock-screen builds."
