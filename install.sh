#!/usr/bin/env bash
# Install the fullstack-audit skill into your Claude skills directory.
#
#   ./install.sh                    -> ~/.claude/skills/fullstack-audit/
#                                      (or $CLAUDE_CONFIG_DIR/skills/...)
#   ./install.sh --project <path>   -> <path>/.claude/skills/fullstack-audit/
#   ./install.sh --force            -> overwrite an existing install
#                                      without asking
set -euo pipefail

is_blank() {
  [ -z "${1//[[:space:]]/}" ]
}

project=""
force=0
while [ $# -gt 0 ]; do
  case "$1" in
    --project)
      [ $# -ge 2 ] || { echo "error: --project needs a path" >&2; exit 2; }
      ! is_blank "$2" || { echo "error: --project needs a path" >&2; exit 2; }
      project="$2"; shift 2 ;;
    --project=*)
      project="${1#--project=}"
      ! is_blank "$project" || { echo "error: --project needs a path" >&2; exit 2; }
      shift ;;
    --force|-f) force=1; shift ;;
    -h|--help)
      sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "error: unknown argument: $1 (try --help)" >&2; exit 2 ;;
  esac
done

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
src="$script_dir/fullstack-audit"
if [ ! -f "$src/SKILL.md" ]; then
  echo "error: $src/SKILL.md not found — run this from a clone of the repo." >&2
  exit 1
fi

if [ -n "$project" ]; then
  if { [ -e "$project" ] || [ -L "$project" ]; } && [ ! -d "$project" ]; then
    echo "error: --project path is not a directory: $project" >&2
    exit 2
  fi
  dest="$project/.claude/skills/fullstack-audit"
elif [ -n "${CLAUDE_CONFIG_DIR:-}" ]; then
  if is_blank "$CLAUDE_CONFIG_DIR"; then
    echo "error: CLAUDE_CONFIG_DIR must not be whitespace-only" >&2
    exit 2
  fi
  dest="$CLAUDE_CONFIG_DIR/skills/fullstack-audit"
else
  dest="$HOME/.claude/skills/fullstack-audit"
fi

if { [ -e "$dest" ] || [ -L "$dest" ]; } && [ "$force" -ne 1 ]; then
  if [ -t 0 ]; then
    printf '%s already exists. Overwrite it? [y/N] ' "$dest"
    read -r answer || answer=""
    case "$answer" in
      y|Y|[yY][eE][sS]) ;;
      *) echo "Not overwriting. Nothing changed."; exit 0 ;;
    esac
  else
    echo "error: $dest already exists. Re-run with --force to overwrite." >&2
    exit 1
  fi
fi

is_junk() {
  local name="$1"
  case "$name" in
    __pycache__|.DS_Store|Thumbs.db|desktop.ini) return 0 ;;
    *.pyc|*.pyo|._*) return 0 ;;
  esac
  return 1
}

copy_skill_tree() {
  local from="$1"
  local to="$2"
  local entry name
  mkdir -p "$to"
  for entry in "$from"/* "$from"/.[!.]* "$from"/..?*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    name="$(basename "$entry")"
    [ "$name" = "evals" ] && continue
    is_junk "$name" && continue
    if [ -d "$entry" ] && [ ! -L "$entry" ]; then
      copy_skill_tree "$entry" "$to/$name"
    else
      cp -R "$entry" "$to/$name"
    fi
  done
}

mkdir -p "$(dirname "$dest")"
# Copy into a temp sibling first so a failed copy never leaves a
# half-installed skill behind, then swap it into place.
tmp="$(mktemp -d "$(dirname "$dest")/.fullstack-audit-install.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
copy_skill_tree "$src" "$tmp/fullstack-audit"

backup=""
if [ -e "$dest" ] || [ -L "$dest" ]; then
  backup="${dest}.bak.$$"
  mv "$dest" "$backup"
fi

if mv "$tmp/fullstack-audit" "$dest"; then
  if [ -n "$backup" ]; then
    rm -rf "$backup"
  fi
else
  status=$?
  if [ -n "$backup" ] && [ ! -e "$dest" ] && [ ! -L "$dest" ]; then
    mv "$backup" "$dest" || true
  fi
  exit "$status"
fi

echo "Installed fullstack-audit to $dest"
echo "Start a new Claude Code session to pick it up."
echo
echo "Prerequisites for the browser checks (skip if already installed):"
echo "  npm i -g playwright && npx playwright install chromium"
