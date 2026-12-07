#!/usr/bin/env bash
# Build the User-Mode Linux kernel the testnet boots (see TestUML).
#
# Usage: transport/lattice/testnet/build-uml.sh KERNEL_SRC OUT_DIR
#
# KERNEL_SRC is any Linux source tree with arch/um (6.x or later). Radonux/palaestra's
# third_party/linux adds HZ=1000 for UML and seeded randomness; with that tree,
# pass SEEDED=1 to turn the latter on. Produces OUT_DIR/linux.
set -euo pipefail

SRC="$(cd "${1:?usage: build-uml.sh KERNEL_SRC OUT_DIR}" && pwd)"
OUT="${2:?usage: build-uml.sh KERNEL_SRC OUT_DIR}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

fragments=("$HERE/uml.config")
if [[ "${SEEDED:-0}" == 1 ]]; then
    printf '%s\n' '# CONFIG_UML_RANDOM is not set' '# CONFIG_HW_RANDOM is not set' 'CONFIG_UML_SEEDED_RANDOM=y' > "$OUT/seeded.config"
    fragments+=("$OUT/seeded.config")
fi
make -s -C "$SRC" O="$OUT" ARCH=um x86_64_defconfig
"$SRC/scripts/kconfig/merge_config.sh" -m -O "$OUT" "$OUT/.config" "${fragments[@]}" > /dev/null
make -s -C "$SRC" O="$OUT" ARCH=um olddefconfig
missing=0
for fragment in "${fragments[@]}"; do
    while IFS= read -r line; do
        grep -qxF -- "$line" "$OUT/.config" || { echo "not applied: $line" >&2; missing=1; }
    done < <(grep -E '^(CONFIG_|# CONFIG_.* is not set)' "$fragment")
done
(( missing == 0 ))
make -s -C "$SRC" O="$OUT" ARCH=um -j"$(nproc)" linux
echo "built $OUT/linux"
