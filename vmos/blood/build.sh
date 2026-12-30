#!/bin/sh
# Builds the program so that it also starts on Ubuntu 22.04 (glibc 2.35). Blood asks the linker to pack the program's relocations (DT_RELR), and glibc before 2.36 refuses such a program,
# so the compiler it calls is wrapped here to leave that one option out.
set -eu
cd "$(dirname "$0")"
OUT="bin/yadoblood-linux-$(uname -m)"
CC=$(mktemp); trap 'rm -f "$CC"' EXIT
cat > "$CC" <<'W'
#!/bin/sh
n=$#
while [ "$n" -gt 0 ]; do
  a=$1; shift; n=$((n - 1))
  [ "$a" = "-Wl,-z,pack-relative-relocs" ] || set -- "$@" "$a"
done
exec clang "$@"
W
chmod 0755 "$CC"
BLOOD_CC="$CC" BLOOD_CPU=generic blood build yadoblood.main --release -o "$OUT"
if grep -q GLIBC_ABI_DT_RELR "$OUT"; then echo "This program would not start on Ubuntu 22.04." >&2; exit 1; fi
