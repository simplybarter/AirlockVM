#!/usr/bin/env bash
# ==============================================================================
# AirlockVM Multi-IDE & Agent MCP Client Connector
# Registers or removes AirlockVM MCP server across major IDEs and AI agent harnesses.
# Supports: Antigravity, Gemini CLI, VS Code, Cursor, Claude, Windsurf, JetBrains Junie & Universal .mcp.json
#
# Each platform is only written where it actually reads MCP configuration:
#   Platform      Global (--global, under $HOME)            Project (--target <dir>)                 Root key
#   Antigravity   ~/.gemini/config/mcp_config.json          .agents/plugins/airlock/ (+plugin.json)  mcpServers
#   Gemini CLI    ~/.gemini/settings.json                   .gemini/settings.json                    mcpServers
#   VS Code       ~/.config/Code/User/mcp.json              .vscode/mcp.json                         servers
#   Cursor        ~/.cursor/mcp.json                        .cursor/mcp.json                         mcpServers
#   Claude        ~/.claude.json, Claude Desktop config     .mcp.json                                mcpServers
#   Windsurf      ~/.codeium/windsurf/mcp_config.json       (no project-level config)                mcpServers
#   JetBrains     ~/.junie/mcp/mcp.json (Junie)             .junie/mcp/mcp.json                      mcpServers
#   Universal     (none)                                    .mcp.json                                mcpServers
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AIRLOCK_ROOT="$SCRIPT_DIR"

# Resolve airlock-mcp binary: prefer standard user tool (~/.local/bin), then PATH, then local .venv
if [[ "${AIRLOCK_USE_VENV:-false}" == "true" && -x "${AIRLOCK_ROOT}/.venv/bin/airlock-mcp" ]]; then
  AIRLOCK_MCP_BIN="${AIRLOCK_ROOT}/.venv/bin/airlock-mcp"
elif [[ -x "${HOME}/.local/bin/airlock-mcp" ]]; then
  AIRLOCK_MCP_BIN="${HOME}/.local/bin/airlock-mcp"
elif command -v airlock-mcp >/dev/null 2>&1; then
  AIRLOCK_MCP_BIN="$(command -v airlock-mcp)"
elif [[ -x "${AIRLOCK_ROOT}/.venv/bin/airlock-mcp" ]]; then
  AIRLOCK_MCP_BIN="${AIRLOCK_ROOT}/.venv/bin/airlock-mcp"
else
  AIRLOCK_MCP_BIN="${HOME}/.local/bin/airlock-mcp"
fi

if [[ -x "${AIRLOCK_ROOT}/.venv/bin/python" ]]; then
  AIRLOCK_PYTHON="${AIRLOCK_ROOT}/.venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
  AIRLOCK_PYTHON="$(command -v python3)"
else
  AIRLOCK_PYTHON="python3"
fi

MODE="target"
TARGET_DIR=""
ACTION="add"
DRY_RUN=false
AUTO_YES=false
PORTABLE=false
PLATFORMS=()

# Terminal color codes for target highlighting
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  BOLD='\033[1m'
  CYAN='\033[1;36m'
  GREEN='\033[1;32m'
  YELLOW='\033[1;33m'
  RESET='\033[0m'
else
  BOLD=''
  CYAN=''
  GREEN=''
  YELLOW=''
  RESET=''
fi

show_help() {
  cat <<EOF
AirlockVM Multi-IDE & Agent MCP Client Connector

Usage:
  ./connect_airlock.sh [MODE] [PLATFORMS...] [OPTIONS]

Modes:
  -t, --target <path>     Register into a specific project workspace (default: current directory '.')
  -g, --global            Register globally into user home configs
  -l, --list              Inspect current AirlockVM registrations across all platforms

Platform Selectors (default: --detected for add; --all for --remove and --list):
      --detected          Only platforms found on this machine (CLI on PATH or standard install location)
      --detect            Report which platforms are detected on this machine (with evidence) and exit
  -a, --all               Every supported platform, whether or not it is installed
      --antigravity       Google Antigravity (global or project plugin)
      --gemini            Gemini CLI (settings.json)
      --vscode            Visual Studio Code (native Copilot agent & extensions)
      --cursor            Cursor IDE
      --claude            Claude Desktop & Claude Code CLI
      --windsurf          Codeium Windsurf IDE (global only)
      --jetbrains         JetBrains Junie (IntelliJ, PyCharm, WebStorm)
      --universal         Standard root-level .mcp.json (project only; Neovim, CLI tools)

Options:
      --portable          Write the bare command 'airlock-mcp' (resolved via PATH) instead of this machine's
                          absolute path, so committed project configs work on other machines
  -y, --yes               Automatic yes to confirmation prompt (non-interactive)
  -r, --remove            Remove AirlockVM MCP registration
  -d, --dry-run           Preview configuration updates without modifying disk
  -h, --help              Show this help message

Examples:
  # Connect the platforms detected on this machine in the current project:
  ./connect_airlock.sh

  # Connect every supported platform in a specific project workspace (installed or not):
  ./connect_airlock.sh --target /path/to/my-app --all

  # Connect VS Code and Antigravity globally for the current user:
  ./connect_airlock.sh --global --vscode --antigravity

  # Connect all platforms globally:
  ./connect_airlock.sh --global --all

  # Write a machine-independent command (safe to commit in a project):
  ./connect_airlock.sh --target /path/to/my-app --portable

  # Preview changes for Cursor and Claude in dry-run mode:
  ./connect_airlock.sh --target /path/to/my-app --cursor --claude --dry-run

  # Show which platforms are detected on this machine:
  ./connect_airlock.sh --detect

  # Check active AirlockVM registrations:
  ./connect_airlock.sh --list
EOF
}

# Parse Arguments
while [[ $# -gt 0 ]]; do
  case "$1" in
    -t|--target)
      MODE="target"
      TARGET_DIR="$2"
      shift 2
      ;;
    -g|--global)
      MODE="global"
      shift
      ;;
    -l|--list)
      ACTION="list"
      shift
      ;;
    -a|--all)
      PLATFORMS+=("all")
      shift
      ;;
    --detected)
      PLATFORMS+=("detected")
      shift
      ;;
    --detect)
      ACTION="detect"
      shift
      ;;
    --antigravity)
      PLATFORMS+=("antigravity")
      shift
      ;;
    --gemini)
      PLATFORMS+=("gemini")
      shift
      ;;
    --vscode|--code)
      PLATFORMS+=("vscode")
      shift
      ;;
    --cursor)
      PLATFORMS+=("cursor")
      shift
      ;;
    --claude)
      PLATFORMS+=("claude")
      shift
      ;;
    --windsurf)
      PLATFORMS+=("windsurf")
      shift
      ;;
    --jetbrains|--idea)
      PLATFORMS+=("jetbrains")
      shift
      ;;
    --universal)
      PLATFORMS+=("universal")
      shift
      ;;
    --portable)
      PORTABLE=true
      shift
      ;;
    -y|--yes)
      AUTO_YES=true
      shift
      ;;
    -r|--remove|--uninstall)
      ACTION="remove"
      shift
      ;;
    -d|--dry-run)
      DRY_RUN=true
      shift
      ;;
    -h|--help)
      show_help
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      show_help
      exit 1
      ;;
  esac
done

# Validate AirlockVM binary
if [[ ! -x "$AIRLOCK_MCP_BIN" && ! -f "$AIRLOCK_MCP_BIN" && ! -f "$AIRLOCK_PYTHON" ]]; then
  echo "Error: AirlockVM MCP server binary not found at ${AIRLOCK_MCP_BIN} or ${AIRLOCK_ROOT}/.venv" >&2
  echo "Please install it first:" >&2
  echo "  ./install_airlock_mcp.sh" >&2
  exit 1
fi

COMMAND_PATH="$AIRLOCK_MCP_BIN"
if [[ ! -f "$COMMAND_PATH" ]]; then
  COMMAND_PATH="$AIRLOCK_PYTHON"
  ARGS_LIST='["-m", "airlock.mcp.server"]'
else
  ARGS_LIST='[]'
fi

# --portable: avoid embedding a machine-specific absolute path in (possibly committed) config files.
if [[ "$PORTABLE" == "true" && "$ACTION" == "add" ]]; then
  COMMAND_PATH="airlock-mcp"
  ARGS_LIST='[]'
  if ! command -v airlock-mcp >/dev/null 2>&1; then
    echo "Warning: 'airlock-mcp' is not on PATH here; --portable configs only work where it is installed on PATH." >&2
  fi
fi

# --- Platform detection -------------------------------------------------------
# A platform counts as "in use" when its CLI/app is found on PATH or in a standard install
# location. Leftover user config directories alone (e.g. ~/.cursor after an uninstall) do not count.
have_cmd() { command -v "$1" >/dev/null 2>&1; }

# Each matcher records human-readable evidence in DETECT_EVIDENCE when it succeeds.
DETECT_EVIDENCE=""
cmd_ev() {
  local c
  for c in "$@"; do
    if have_cmd "$c"; then DETECT_EVIDENCE="'${c}' on PATH ($(command -v "$c"))"; return 0; fi
  done
  return 1
}
path_ev() {
  local g m
  for g in "$@"; do
    m="$(compgen -G "$g" 2>/dev/null | head -n 1 || true)"
    if [[ -n "$m" ]]; then DETECT_EVIDENCE="found ${m}"; return 0; fi
  done
  return 1
}

detect_platform() {
  DETECT_EVIDENCE=""
  case "$1" in
    antigravity)
      cmd_ev agy antigravity \
        || path_ev "${HOME}/.gemini/antigravity" "${HOME}/Applications/antigravity*" "/opt/Antigravity*" ;;
    gemini)
      cmd_ev gemini ;;
    vscode)
      cmd_ev code code-insiders || path_ev "${HOME}/.config/Code" "/opt/visual-studio-code" ;;
    cursor)
      cmd_ev cursor cursor-agent \
        || path_ev "${HOME}/Applications/*ursor*" "/opt/Cursor*" "${HOME}/.local/share/applications/cursor*.desktop" "/usr/share/applications/cursor*.desktop" ;;
    claude)
      cmd_ev claude claude-desktop || path_ev "${HOME}/.claude/local/claude" "${HOME}/.config/Claude" ;;
    windsurf)
      cmd_ev windsurf || path_ev "/opt/Windsurf*" "${HOME}/.codeium/windsurf" ;;
    jetbrains)
      cmd_ev junie idea pycharm webstorm goland clion phpstorm rubymine rider \
        || path_ev "${HOME}/.junie" "${HOME}/.config/JetBrains" "${HOME}/.local/share/JetBrains" "/opt/idea*" "/opt/pycharm*" ;;
    *)
      return 1 ;;
  esac
}

platform_label() {
  case "$1" in
    antigravity) echo "Antigravity" ;;
    gemini) echo "Gemini CLI" ;;
    vscode) echo "VS Code" ;;
    cursor) echo "Cursor" ;;
    claude) echo "Claude" ;;
    windsurf) echo "Windsurf" ;;
    jetbrains) echo "JetBrains Junie" ;;
    universal) echo "Universal (.mcp.json)" ;;
    *) echo "$1" ;;
  esac
}

# --detect: report which platforms are present on this machine, with evidence, then exit.
if [[ "$ACTION" == "detect" ]]; then
  echo "============================================================"
  echo " AirlockVM Platform Detection"
  echo "============================================================"
  detected_count=0
  for d in antigravity gemini vscode cursor claude windsurf jetbrains; do
    if detect_platform "$d"; then
      detected_count=$((detected_count + 1))
      printf ' [DETECTED]   %-18s %s\n' "$(platform_label "$d")" "$DETECT_EVIDENCE"
    else
      printf ' [NOT FOUND]  %-18s\n' "$(platform_label "$d")"
    fi
  done
  printf ' [ALWAYS]     %-18s %s\n' "$(platform_label universal)" "generic; only used with --universal or --all"
  echo "============================================================"
  echo " ${detected_count} platform(s) detected. Default connect/--detected configures only these."
  exit 0
fi

# Platform selection:
#   (no flags)  -> only platforms detected on this machine (never the generic .mcp.json); remove/list use every platform
#   --detected  -> same as no flags
#   --all       -> every supported platform, detected or not
#   --<name>    -> exactly that platform (warns if it is not detected)
ALL_PLATFORMS=("antigravity" "gemini" "vscode" "cursor" "claude" "windsurf" "jetbrains" "universal")
DETECTABLE_PLATFORMS=("antigravity" "gemini" "vscode" "cursor" "claude" "windsurf" "jetbrains")

if [[ ${#PLATFORMS[@]} -eq 0 ]]; then
  if [[ "$ACTION" == "add" ]]; then
    PLATFORMS=("detected")
  else
    PLATFORMS=("all")
  fi
fi

EXPANDED_PLATFORMS=()
AUTO_SELECTED=false
add_platform() {
  local q
  for q in "${EXPANDED_PLATFORMS[@]+"${EXPANDED_PLATFORMS[@]}"}"; do
    [[ "$q" == "$1" ]] && return 0
  done
  EXPANDED_PLATFORMS+=("$1")
}
for p in "${PLATFORMS[@]}"; do
  case "$p" in
    all)
      EXPANDED_PLATFORMS=("${ALL_PLATFORMS[@]}")
      AUTO_SELECTED=true
      break
      ;;
    detected)
      AUTO_SELECTED=true
      for d in "${DETECTABLE_PLATFORMS[@]}"; do
        if detect_platform "$d"; then add_platform "$d"; fi
      done
      ;;
    *)
      if [[ "$p" != "universal" ]] && ! detect_platform "$p"; then
        echo "Warning: '$p' was requested but does not appear to be installed or in use on this machine; configuring it anyway." >&2
      fi
      add_platform "$p"
      ;;
  esac
done

if [[ ${#EXPANDED_PLATFORMS[@]} -eq 0 ]]; then
  echo "No supported IDE or agent platform was detected on this machine." >&2
  echo "Select platforms explicitly (e.g. --antigravity --vscode --cursor) or use --all." >&2
  exit 1
fi

# Resolve Target Path if target mode (defaults to current directory '.' if unspecified)
TARGET_ROOT=""
if [[ "$MODE" == "target" && "$ACTION" != "list" ]]; then
  if [[ -z "$TARGET_DIR" ]]; then
    TARGET_DIR="."
  fi
  if [[ ! -d "$TARGET_DIR" ]]; then
    echo "Error: Target directory does not exist: $TARGET_DIR" >&2
    exit 1
  fi
  TARGET_ROOT="$(cd "$TARGET_DIR" && pwd)"
fi

# Resolve file map
# Format: PLATFORM|SCOPE|ROOT_KEY|FILE_PATH
# ROOT_KEY is the top-level JSON object holding server entries (VS Code uses "servers"; all others "mcpServers").
CONFIG_TARGETS=()

add_target() { CONFIG_TARGETS+=("$1|$2|$3|$4"); }

# Explicitly requested platform that has no config location in this scope: tell the user instead of
# silently creating a file nothing reads (suppressed for --all, auto-detection and --list).
skip_notice() {
  if [[ "$AUTO_SELECTED" != "true" && "$ACTION" != "list" ]]; then
    echo "Note: $1 has no $2-level MCP config; skipped. $3" >&2
  fi
}

resolve_targets() {
  local scope="$1"
  local base="$2"

  for plat in "${EXPANDED_PLATFORMS[@]}"; do
    case "$plat" in
      antigravity)
        if [[ "$scope" == "global" ]]; then
          add_target "Antigravity" global mcpServers "${HOME}/.gemini/config/mcp_config.json"
        else
          add_target "Antigravity" project mcpServers "${base}/.agents/plugins/airlock/mcp_config.json"
        fi
        ;;
      gemini)
        if [[ "$scope" == "global" ]]; then
          add_target "Gemini CLI" global mcpServers "${HOME}/.gemini/settings.json"
        else
          add_target "Gemini CLI" project mcpServers "${base}/.gemini/settings.json"
        fi
        ;;
      vscode)
        if [[ "$scope" == "global" ]]; then
          add_target "VS Code" global servers "${HOME}/.config/Code/User/mcp.json"
        else
          add_target "VS Code" project servers "${base}/.vscode/mcp.json"
        fi
        ;;
      cursor)
        if [[ "$scope" == "global" ]]; then
          add_target "Cursor" global mcpServers "${HOME}/.cursor/mcp.json"
        else
          add_target "Cursor" project mcpServers "${base}/.cursor/mcp.json"
        fi
        ;;
      claude)
        if [[ "$scope" == "global" ]]; then
          add_target "Claude Desktop" global mcpServers "${HOME}/.config/Claude/claude_desktop_config.json"
          add_target "Claude Code CLI" global mcpServers "${HOME}/.claude.json"
        else
          add_target "Claude Code CLI" project mcpServers "${base}/.mcp.json"
        fi
        ;;
      windsurf)
        if [[ "$scope" == "global" ]]; then
          add_target "Windsurf" global mcpServers "${HOME}/.codeium/windsurf/mcp_config.json"
        else
          skip_notice "Windsurf" project "Use --global."
        fi
        ;;
      jetbrains)
        if [[ "$scope" == "global" ]]; then
          add_target "JetBrains Junie" global mcpServers "${HOME}/.junie/mcp/mcp.json"
        else
          add_target "JetBrains Junie" project mcpServers "${base}/.junie/mcp/mcp.json"
        fi
        ;;
      universal)
        if [[ "$scope" == "project" ]]; then
          add_target "Universal Root" project mcpServers "${base}/.mcp.json"
        else
          skip_notice "Universal (.mcp.json)" global "Use --target <dir>."
        fi
        ;;
    esac
  done
}

if [[ "$ACTION" == "list" ]]; then
  # For list, collect all known global paths and any target path if specified
  resolve_targets "global" "${HOME}"
  if [[ -n "$TARGET_DIR" ]]; then
    resolve_targets "project" "$(cd "$TARGET_DIR" && pwd)"
  fi
else
  if [[ "$MODE" == "global" ]]; then
    TARGET_DISPLAY="Global User Environment (${HOME})"
    resolve_targets "global" "${HOME}"
  else
    TARGET_DISPLAY="${TARGET_ROOT}"
    resolve_targets "project" "$TARGET_ROOT"
  fi
fi

# Nothing to do if every selected platform lacks a config location in this scope
if [[ ${#CONFIG_TARGETS[@]} -eq 0 ]]; then
  echo "Error: none of the selected platforms support this scope (${MODE}); nothing to do." >&2
  exit 1
fi

# Pre-execution summary, target highlighting, and interactive confirmation
if [[ "$ACTION" != "list" ]]; then
  echo -e "============================================================"
  echo -e " ${BOLD}AirlockVM Multi-IDE Client Connector${RESET}"
  echo -e "============================================================"
  if [[ "$DRY_RUN" == "true" ]]; then
    echo -e " Action:           ${BOLD}${YELLOW}${ACTION^^} (DRY-RUN)${RESET}"
  else
    echo -e " Action:           ${BOLD}${ACTION^^}${RESET}"
  fi
  echo -e " Target Location:  ${BOLD}${CYAN}${TARGET_DISPLAY}${RESET}"
  echo -e " Command Target:   ${GREEN}${COMMAND_PATH}${RESET}"
  echo -e " Target Configs:"
  declare -A seen_preview_paths=()
  for item in "${CONFIG_TARGETS[@]}"; do
    IFS="|" read -r label scope _root_key path <<< "$item"
    if [[ -z "${seen_preview_paths["$path"]:-}" ]]; then
      seen_preview_paths["$path"]=1
      if [[ "$scope" == "global" && "$ACTION" == "add" && ! -d "$(dirname "$path")" ]]; then
        echo -e "   • ${label} (${scope}): ${path} [skipped: IDE not installed]"
      else
        echo -e "   • ${BOLD}${label}${RESET} (${scope}): ${path}"
      fi
    fi
  done
  echo -e "============================================================"

  if [[ "$DRY_RUN" != "true" && "$AUTO_YES" != "true" ]]; then
    if [[ -t 0 ]]; then
      read -r -p "Apply these configuration changes? [y/N]: " confirm
    else
      if ! read -r confirm; then
        echo -e "${YELLOW}Aborted: Non-interactive execution requires -y/--yes to confirm changes.${RESET}" >&2
        exit 1
      fi
    fi
    if [[ ! "$confirm" =~ ^[Yy]([Ee][Ss])?$ ]]; then
      echo "Aborted by user."
      exit 0
    fi
  fi
fi

# Execute Multi-Target Update via Python (passing values via environment variables to avoid shell interpolation bugs)
AIRLOCK_RAW_TARGETS="$(printf '%s\n' "${CONFIG_TARGETS[@]}")" \
AIRLOCK_ACTION="$ACTION" \
AIRLOCK_DRY_RUN="$DRY_RUN" \
AIRLOCK_COMMAND_PATH="$COMMAND_PATH" \
AIRLOCK_ARGS_LIST="$ARGS_LIST" \
"$AIRLOCK_PYTHON" - <<'PYEOF'
import json
import os
import shutil
import sys

raw_targets = os.environ.get("AIRLOCK_RAW_TARGETS", "").strip().splitlines()
action = os.environ.get("AIRLOCK_ACTION", "add")
dry_run = os.environ.get("AIRLOCK_DRY_RUN", "false").lower() in ("true", "1", "yes")
command_path = os.environ.get("AIRLOCK_COMMAND_PATH", "")
args_list = json.loads(os.environ.get("AIRLOCK_ARGS_LIST", "[]"))

server_entry = {"command": command_path}
if args_list:
    server_entry["args"] = args_list

# VS Code requires an explicit transport type under its "servers" root key.
VSCODE_ROOT_KEY = "servers"
LEGACY_ROOT_KEY = "mcpServers"


def build_entry(root_key):
    if root_key == VSCODE_ROOT_KEY:
        return {"type": "stdio", **server_entry}
    return dict(server_entry)


def load_json(path):
    """Return (document, error). A missing or empty file yields ({}, None); invalid JSON yields (None, reason)."""
    if not os.path.exists(path):
        return {}, None
    try:
        with open(path, "r", encoding="utf-8") as f:
            text = f.read()
        if not text.strip():
            return {}, None
        doc = json.loads(text)
    except Exception as e:  # noqa: BLE001 - report any read/parse failure and refuse to overwrite
        return None, str(e)
    if not isinstance(doc, dict):
        return None, "top-level JSON value is not an object"
    return doc, None


# Deduplicate target file paths while preserving label
seen = set()
targets = []
for line in raw_targets:
    if not line.strip():
        continue
    label, scope, root_key, path = line.split("|", 3)
    if path not in seen:
        seen.add(path)
        targets.append((label, scope, root_key, path))

if action == "list":
    print("============================================================")
    print(" AirlockVM MCP Client Registration Status")
    print(" Command: " + command_path)
    print("============================================================")
    for label, scope, root_key, path in targets:
        exists = os.path.exists(path)
        is_registered = False
        is_antigravity_plugin = (label == "Antigravity" and scope == "project")
        plugin_manifest = os.path.join(os.path.dirname(path), "plugin.json")
        if exists:
            doc, _err = load_json(path)
            if doc is not None:
                servers = doc.get(root_key)
                has_server = isinstance(servers, dict) and "airlock" in servers
                is_registered = has_server and (not is_antigravity_plugin or os.path.exists(plugin_manifest))
        status_str = "[ACTIVE]    " if is_registered else ("[FILE EXISTS]" if exists else "[NOT FOUND] ")
        print(f" {status_str} {label:<16} ({scope:<7}) -> {path}")
    sys.exit(0)

if dry_run:
    print("[*] Simulating configuration updates (DRY-RUN)...")
else:
    print("[*] Applying configuration updates...")
print("------------------------------------------------------------")

modified_count = 0
error_count = 0

for label, scope, root_key, path in targets:
    # In project mode, if creating a new file, ensure directory exists
    # If in global mode, skip if parent config folder doesn't exist to avoid cluttering unused IDEs
    parent_dir = os.path.dirname(path)
    is_antigravity_plugin = (label == "Antigravity" and scope == "project")
    plugin_manifest_path = os.path.join(parent_dir, "plugin.json")

    if scope == "global" and action == "add" and not os.path.exists(parent_dir):
        # Don't create global directories for IDEs the user hasn't installed
        continue

    # Never overwrite a file we cannot parse (e.g. JSONC with comments): that would destroy the user's other servers.
    data, load_error = load_json(path)
    if data is None:
        error_count += 1
        print(
            f"[-] Skipped {label} ({scope}): {path} could not be parsed ({load_error}); "
            "refusing to overwrite. Fix or remove the file, or add the server manually.",
            file=sys.stderr,
        )
        continue

    servers = data.get(root_key)
    if servers is not None and not isinstance(servers, dict):
        error_count += 1
        print(f"[-] Skipped {label} ({scope}): '{root_key}' in {path} is not a JSON object.", file=sys.stderr)
        continue

    changed = False
    manifest_changed = False
    manifest_data = {}

    if action == "add":
        entry = build_entry(root_key)
        if servers is None:
            servers = {}
            data[root_key] = servers
            changed = True
        if servers.get("airlock") != entry:
            servers["airlock"] = entry
            changed = True

        # Migrate stale entries written under the wrong root key by older connector versions.
        if root_key == VSCODE_ROOT_KEY:
            legacy = data.get(LEGACY_ROOT_KEY)
            if isinstance(legacy, dict) and "airlock" in legacy:
                del legacy["airlock"]
                if not legacy:
                    del data[LEGACY_ROOT_KEY]
                changed = True

        if is_antigravity_plugin:
            if os.path.exists(plugin_manifest_path):
                try:
                    with open(plugin_manifest_path, "r", encoding="utf-8") as f:
                        existing_manifest = json.load(f)
                    if isinstance(existing_manifest, dict):
                        manifest_data = existing_manifest
                except Exception:
                    manifest_data = {}
            if manifest_data.get("name") != "airlock" or not os.path.exists(plugin_manifest_path):
                manifest_data["name"] = "airlock"
                manifest_changed = True

    elif action == "remove":
        if isinstance(servers, dict) and "airlock" in servers:
            del servers["airlock"]
            changed = True
        if root_key == VSCODE_ROOT_KEY:
            legacy = data.get(LEGACY_ROOT_KEY)
            if isinstance(legacy, dict) and "airlock" in legacy:
                del legacy["airlock"]
                if not legacy:
                    del data[LEGACY_ROOT_KEY]
                changed = True

        # For workspace Antigravity plugin, remove .agents/plugins/airlock/ cleanly if no other servers remain
        if is_antigravity_plugin and os.path.exists(parent_dir):
            remaining = data.get(root_key, {}) if isinstance(data.get(root_key), dict) else {}
            if not remaining:
                modified_count += 1
                if dry_run:
                    print(f"[DRY-RUN] Would remove {label} ({scope}) plugin directory: {parent_dir}")
                else:
                    shutil.rmtree(parent_dir, ignore_errors=True)
                    print(f"[✓] Removed {label} ({scope}) plugin directory: {parent_dir}")
                continue

    if changed or manifest_changed or (action == "add" and not os.path.exists(path)):
        modified_count += 1
        output = json.dumps(data, indent=2) + "\n"
        if dry_run:
            if manifest_changed:
                print(f"[DRY-RUN] Would update {label} ({scope}) manifest: {plugin_manifest_path}")
            if changed or not os.path.exists(path):
                print(f"[DRY-RUN] Would update {label} ({scope}): {path}")
        else:
            os.makedirs(parent_dir, exist_ok=True)
            if manifest_changed:
                with open(plugin_manifest_path, "w", encoding="utf-8") as f:
                    f.write(json.dumps(manifest_data, indent=2) + "\n")
                print(f"[✓] Updated {label} ({scope}) manifest: {plugin_manifest_path}")
            if changed or not os.path.exists(path):
                if os.path.exists(path):
                    shutil.copy2(path, path + ".airlock.bak")
                with open(path, "w", encoding="utf-8") as f:
                    f.write(output)
                print(f"[✓] Updated {label} ({scope}): {path}")
    else:
        print(f"[=] Unchanged {label} ({scope}): {path}")

print("------------------------------------------------------------")
print(f"[✓] Completed. Total configs {'evaluated' if dry_run else 'updated'}: {modified_count}")
if error_count:
    print(f"[-] {error_count} config file(s) were skipped due to errors (see above).", file=sys.stderr)
    sys.exit(1)
PYEOF
