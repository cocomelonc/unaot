#!/usr/bin/env bash
# one-shot: analyze a WAMR .aot with PyGhidra + AotLoader.py (headless).
# the loader self-creates a program whose language matches the .aot target arch.
#
#   ghidra/pyghidra-load.sh reference/corpus/add.aot
#
# env overrides: GHIDRA_INSTALL_DIR, PYGHIDRA_VENV
set -euo pipefail
export GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR:-$HOME/ghidra_12.1.2_PUBLIC}"
VENV="${PYGHIDRA_VENV:-$HOME/.venvs/pyghidra}"
here="$(cd "$(dirname "$0")" && pwd)"
aot="${1:?usage: pyghidra-load.sh <file.aot>}"
proj="$(mktemp -d)"
"$VENV/bin/pyghidra" "$here/AotLoader.py" "$(readlink -f "$aot")" \
    --project-path "$proj" --project-name aot 2>&1 |
  grep -avE '^(INFO|WARN|Using|openjdk|SLF4J|log4j)' || true
rm -rf "$proj"
