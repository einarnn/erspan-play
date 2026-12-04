#!/usr/bin/env bash
# Refreshes internal/refdata/data from the public registries.
# Downloads go to a fresh temporary directory and are parsed (never executed)
# by tools/refdata-gen, which keeps only identifiers and organisation names.
set -euo pipefail
cd "$(dirname "$0")/.."
dl=$(mktemp -d "${TMPDIR:-/tmp}/erspan-refdata.XXXXXX")
trap '[[ -n ${dl:-} && -d $dl ]] && rm -rf -- "$dl"' EXIT
fetch() { curl -fsSL --max-time 120 -A "erspan-refdata-update" -o "$dl/$1" "$2"; echo "fetched $1 ($(wc -c <"$dl/$1") bytes)"; }
fetch oui.csv   https://standards-oui.ieee.org/oui/oui.csv
fetch mam.csv   https://standards-oui.ieee.org/oui28/mam.csv
fetch oui36.csv https://standards-oui.ieee.org/oui36/oui36.csv
fetch iab.csv   https://standards-oui.ieee.org/iab/iab.csv
fetch enterprise-numbers.txt https://www.iana.org/assignments/enterprise-numbers.txt
fetch bacnet.html https://bacnet.org/assigned-vendor-ids/
go run ./tools/refdata-gen -ieee "$dl" -pen "$dl/enterprise-numbers.txt" -bacnet "$dl/bacnet.html" -out internal/refdata/data
