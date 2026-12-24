#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
repo=$PWD
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
for lib in ubus libubox usteer; do
    mkdir "$lib"
    archive=$(awk -v prefix="/sources/$lib-" 'index($2,prefix)==1 {print substr($2,10)}' "$repo/sources/SHA256SUMS")
    (cd "$repo/sources"; sed 's@/sources/@@' SHA256SUMS | grep -F "$archive" | sha256sum -c - >&2)
    tar -xaf "$repo/sources/$archive" -C "$lib" --strip-components=1
done
python3 "$repo/openwrt/events/prepare.py" usteer
sh -n usteer/openwrt/usteer/files/etc/init.d/usteer
sh -n "$repo/openwrt/events/roamwatch-event.init"
sh -n "$repo/openwrt/events/usteer-rw"
cc -Os -Wall -Werror -Wmissing-declarations -std=gnu99 -I. -Iubus -c usteer/local_node.c -o local_node.o
cc -Os -Wall -Werror -std=gnu99 usteer/roamwatch-event.c -o sender
cc -Os -Wall -Werror -std=gnu99 -I. -Iubus -Iusteer -ffunction-sections -fdata-sections \
    "$repo/tests/ap-events.c" libubox/blob.c libubox/blobmsg.c -Wl,--gc-sections -o check
./check
