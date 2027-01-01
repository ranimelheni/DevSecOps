#!/usr/bin/env bash
set -euo pipefail

found=$(awk 1 requirements*.txt | tr -d '\r' \
  | sed -E 's/#.*//; s/^[[:space:]]+//; s/[[:space:]]+$//; /^$/d; /^-r requirements\.txt$/d' \
  | sed -E 's/^([A-Za-z0-9._-]+)(\[[A-Za-z0-9,._-]+\])?([[:space:]]*(==|>=|<=|~=)[0-9A-Za-z.*+!,<>= ]+)?$/\1/' \
  | tr 'A-Z_.' 'a-z--' | sort -u)

bad=$(grep -Fxv -f allowed-packages.txt <<< "$found" || true)
if [ -n "$bad" ]; then
  echo "BLOCKED: package(s) not in allowed-packages.txt:"
  echo "$bad"
  exit 1
fi
echo "All dependencies are approved."
