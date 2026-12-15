#!/usr/bin/env bash
#
# Self-test of scripts/check-glibc-baseline.sh.
#
# Each case is a binary the stub objdump describes: its "binary" is a file whose text is the
# `objdump -T` output the stub prints for it, so no case depends on the glibc of the machine that
# runs it. The check runs on the fixture, and the case asserts the exit code and, for a failing
# case, the message that names the symbol.
#
# Usage:
#     scripts/test-check-glibc-baseline.sh
# Exit code 0 when every case passes, 1 otherwise.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECK="$ROOT/scripts/check-glibc-baseline.sh"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

failed=0
passed=0

# The stub prints the fixture file it is given, as objdump prints the table of a binary, and fails
# as objdump does for a file that does not exist.
cat >"$work/objdump" <<'EOF'
#!/usr/bin/env bash
[[ "$1" == -T && -f "$2" ]] || { echo "objdump: '$2': No such file" >&2; exit 1; }
cat "$2"
EOF
chmod +x "$work/objdump"

# symbols <name> <version symbol>... — a fixture binary that imports each symbol at its version.
symbols() {
  local name="$1"
  shift
  {
    printf '\n%s:     file format elf64-x86-64\n\nDYNAMIC SYMBOL TABLE:\n' "$name"
    for entry in "$@"; do
      read -r version symbol <<<"$entry"
      printf '0000000000000000      DF *UND*\t0000000000000000 (%s) %s\n' "$version" "$symbol"
    done
  } >"$work/$name"
}

# expect <name> <code> <message or ''> <binary>... — run the check, compare the exit code, and grep
# its output for the message.
expect() {
  local name="$1" code="$2" message="$3"
  shift 3
  local out actual
  out=$(OBJDUMP="$work/objdump" bash "$CHECK" "$@" 2>&1)
  actual=$?
  if [[ "$actual" != "$code" ]]; then
    echo "FAIL $name: exit $actual, expected $code"
    printf '    %s\n' "$out"
    failed=$((failed + 1))
  elif [[ -n "$message" ]] && ! grep -qF -- "$message" <<<"$out"; then
    echo "FAIL $name: no '$message' in:"
    printf '    %s\n' "$out"
    failed=$((failed + 1))
  else
    passed=$((passed + 1))
  fi
}

symbols baseline "GLIBC_2.2.5 malloc" "GLIBC_2.17 clock_gettime" "GLIBC_2.28 fcntl64"
expect "the baseline itself passes" 0 "needs glibc 2.28 at most" "$work/baseline"

symbols old "GLIBC_2.2.5 malloc" "GLIBC_2.3.2 pthread_cond_wait"
expect "only older versions pass" 0 "needs glibc 2.3.2 at most" "$work/old"

symbols newer "GLIBC_2.2.5 malloc" "GLIBC_2.29 pow" "GLIBC_2.34 __libc_start_main"
expect "a newer version fails" 1 "needs glibc 2.34, newer than 2.28" "$work/newer"
expect "the newer symbol is named" 1 "pow@GLIBC_2.29" "$work/newer"
expect "every newer symbol is named" 1 "__libc_start_main@GLIBC_2.34" "$work/newer"

# 2.3 sorts before 2.28 as a version and after it as text.
symbols text_order "GLIBC_2.3 __ctype_b_loc" "GLIBC_2.28 fcntl64"
expect "versions compare as versions, not as text" 0 "needs glibc 2.28 at most" "$work/text_order"

symbols unversioned "Base malloc"
expect "imported symbols with no glibc version fail" 1 "none at a glibc version" "$work/unversioned"

symbols static
expect "a binary that imports no symbol passes" 0 "imports no symbol (static)" "$work/static"

expect "one failing binary of several fails the check" 1 "needs glibc 2.34" \
  "$work/baseline" "$work/newer"
expect "a binary that cannot be read fails" 1 "cannot read its dynamic symbols" "$work/missing"
expect "no binary is a usage error" 2 "usage"

out=$(OBJDUMP="$work/objdump" bash "$CHECK" "$work/newer" 2>&1)
if grep -qF "malloc@" <<<"$out"; then
  echo "FAIL a symbol at an old version is named: $out"
  failed=$((failed + 1))
else
  passed=$((passed + 1))
fi

echo "glibc baseline self-test: $passed passed, $failed failed"
((failed == 0))
