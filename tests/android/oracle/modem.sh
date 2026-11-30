#!/bin/sh
# Build the emulator's modem simulator as a program of its own, for the
# goldfish radio HAL in the oracle's image:
#
#   modem.sh OUT
#
# makes OUT/gex-modem and OUT/artifacts (its ICC profile and operator
# list). The simulator is Cuttlefish's (host/commands/modem_simulator at the
# image's tag), which the Android Emulator runs in-process for its modem
# port; the few pieces of the emulator's own glue it builds with (its
# SharedFD, jsoncpp, tinyxml2) come from the emulator's tree at a fixed
# commit. Both are Apache-2.0 and fetched, never committed. What this
# directory adds (modem/: stand-ins for the emulator's support library, the
# file locations, and main.cpp) is gex's.
#
# A boot uses it with GEX_MODEM=OUT (boot.sh starts it and points
# GEX_EMULATOR_MODEM at its socket).
set -eu
OUT=$(mkdir -p "${1:?usage: modem.sh OUT}" && cd "$1" && pwd)
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
TAG=android-17.0.0_r1
EMU=538bcdea5479b3857cd8885cbb9306bfec9c7247
CF="https://android.googlesource.com/device/google/cuttlefish/+/refs/tags/$TAG/host/commands/modem_simulator"
GLUE="https://android.googlesource.com/platform/external/qemu/+/$EMU/android/third_party/modem-simulator"
SRC=$OUT/src
if [ ! -f "$SRC/.fetched" ]; then
    rm -rf "$SRC"
    python3 -I "$HERE/modem/fetch.py" "$CF" "$SRC/tree/host/commands/modem_simulator"
    python3 -I "$HERE/modem/fetch.py" "$GLUE" "$SRC/glue"
    touch "$SRC/.fetched"
fi
mkdir -p "$OUT/artifacts/etc/modem_simulator" "$OUT/obj"
rm -rf "$OUT/artifacts/etc/modem_simulator/files"
cp -R "$SRC/tree/host/commands/modem_simulator/files" "$OUT/artifacts/etc/modem_simulator/files"
MS=$SRC/tree/host/commands/modem_simulator
set --
for f in "$MS"/*.cpp; do
    case $(basename "$f") in main.cpp|cf_device_config.cpp) continue ;; esac
    set -- "$@" "$f"
done
set -- "$@" "$SRC/glue/common/libs/fs/shared_fd.cpp" "$SRC/glue/json/jsoncpp.cpp" "$SRC/glue/tinyxml2/tinyxml2.cpp" \
    "$HERE/modem/files.cpp" "$HERE/modem/config.cpp" "$HERE/modem/main.cpp"
objs=
for f in "$@"; do
    o=$OUT/obj/$(basename "$f" .cpp).o
    ${CXX:-clang++} -std=c++20 -O1 -w -DGOLDFISH_SPECIFIC -fexceptions \
        -I"$HERE/modem/shim" -I"$SRC/tree" -I"$MS" -I"$SRC/glue" \
        -I"$SRC/glue/common/libs/fs" -I"$SRC/glue/common/libs/utils" \
        -I"$SRC/glue/json" -I"$SRC/glue/tinyxml2" -c "$f" -o "$o"
    objs="$objs $o"
done
# shellcheck disable=SC2086
${CXX:-clang++} $objs -o "$OUT/gex-modem" -lpthread
echo "modem.sh: $OUT/gex-modem"
