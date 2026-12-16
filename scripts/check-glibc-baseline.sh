#!/usr/bin/env bash
#
# Fails when a Linux binary needs a glibc newer than the oldest one the Client supports.
#
# A binary records, for every glibc symbol it imports, the symbol version it was linked against
# (`GLIBC_2.34`); the dynamic loader refuses to start it on a glibc that lacks one of them. This
# reads those versions from the dynamic symbol table and fails when one is newer than BASELINE —
# the glibc of RHEL 8, the oldest Linux OS version of the support matrix. It is what fails at
# once, on every architecture, before the per-OS test boots an OS.
#
# Usage:
#     scripts/check-glibc-baseline.sh <binary>...
#
# Environment:
#   OBJDUMP  the objdump to read the binaries with (default: objdump);
#            scripts/test-check-glibc-baseline.sh passes a stub.
#
# Needs binutils' objdump, sort -V. Exit code 0 when every binary passes, 1 otherwise.

set -uo pipefail

BASELINE=2.28
OBJDUMP="${OBJDUMP:-objdump}"

if (($# == 0)); then
  echo "usage: $0 <binary>..." >&2
  exit 2
fi

status=0
for binary in "$@"; do
  if ! table=$("$OBJDUMP" -T "$binary" 2>&1); then
    echo "$binary: cannot read its dynamic symbols: $table" >&2
    status=1
    continue
  fi
  newest=$(grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' <<<"$table" | sed 's/^GLIBC_//' | sort -uV | tail -n 1)
  if [[ -z "$newest" ]]; then
    # A static binary imports no symbol and needs no glibc to load. One that imports symbols but
    # none at a glibc version is a table this check did not read.
    if grep -qF '*UND*' <<<"$table"; then
      echo "$binary: imports symbols but none at a glibc version — not a table this check reads" >&2
      status=1
    else
      echo "$binary: imports no symbol (static), needs no glibc to load"
    fi
    continue
  fi
  if [[ "$(printf '%s\n%s\n' "$BASELINE" "$newest" | sort -V | tail -n 1)" != "$BASELINE" ]]; then
    echo "$binary: needs glibc $newest, newer than $BASELINE (RHEL 8) — these symbols:" >&2
    grep -oE '[[:space:]]\(?GLIBC_[0-9.]+\)?[[:space:]]+[^[:space:]]+$' <<<"$table" \
      | awk '{ v = $1; gsub(/[()]|GLIBC_/, "", v); print v, $2 }' \
      | sort -uV | while read -r version symbol; do
        if [[ "$(printf '%s\n%s\n' "$BASELINE" "$version" | sort -V | tail -n 1)" != "$BASELINE" ]]; then
          echo "  $symbol@GLIBC_$version" >&2
        fi
      done
    status=1
  else
    echo "$binary: needs glibc $newest at most (baseline $BASELINE)"
  fi
done
exit "$status"
