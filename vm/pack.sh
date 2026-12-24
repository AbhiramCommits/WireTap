#!/bin/sh
# In the image of vm/Dockerfile, with the repository at /w: build and pack /out/kernel and /out/initrd.
# Usage: vm/pack.sh CELLS_FILE
set -eu
cmake -S /w -B /b -DCMAKE_BUILD_TYPE=RelWithDebInfo -DWIRETAP_BUILD_TESTS=OFF -DWIRETAP_BUILD_ARCHIVE=OFF > /b/configure.log
cmake --build /b -j4 --target wiretap_recv itchsend > /b/build.log 2>&1 || { tail -40 /b/build.log; exit 1; }
r=/tmp/root; mkdir -p $r/bin $r/proc $r/sys $r/dev $r/tmp
cp /bin/busybox $r/bin/
add() { # a program under the name $2, with the libraries it needs
  cp "$1" "$r/bin/$2"
  ldd "$1" | grep -o '/[^ ]*' | while read -r l; do mkdir -p "$r$(dirname "$l")"; cp -L "$l" "$r$l"; done
}
add "$(find /b -name wiretap_recv -type f | head -1)" wiretap_recv
add "$(find /b -name itchsend -type f | head -1)" itchsend
add "$(command -v ethtool)" ethtool
perf=$(ls /usr/bin/perf_* /usr/lib/linux-perf*/perf 2>/dev/null | head -1)
add "${perf:-/usr/bin/perf}" perf
for m in rng-core virtio-rng failover net_failover virtio_net virtio_blk; do
  find /guest -name "$m.ko.xz" -exec sh -c 'xz -dc "$1" > "$2"' _ {} "$r/$m.ko" \;
done
cp vm/init $r/init; cp vm/receive.sh vm/send.sh $r/; cp "$1" $r/cells; chmod +x $r/init
cp /guest/boot/vmlinuz-* /out/kernel
(cd $r && find . | cpio -o -H newc 2>/dev/null | gzip -1) > /out/initrd
