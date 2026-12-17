#!/usr/bin/env bash
# analyze.sh PLAIN.elf OUTDIR - import into Ghidra, analyse, decompile every function.
set -euo pipefail
: "${GHIDRA:=$HOME/tools/ghidra_12.2_PUBLIC}" "${JAVA_HOME:=$HOME/tools/jdk25}"
export JAVA_HOME PATH="$JAVA_HOME/bin:$PATH"
here=$(cd "$(dirname "$0")" && pwd); proj="$(dirname "$here")/private/ghidra"; mkdir -p "$proj"
"$GHIDRA/support/analyzeHeadless" "$proj" "$(basename "$1" .elf)" -import "$1" -overwrite \
  -scriptPath "$here/ghidra" -postScript DecompileAll.java "$(realpath -m "$2")"
