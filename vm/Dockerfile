# Builds wiretap_recv and itchsend and packs them with a stock Debian kernel for the two guests.
FROM debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential cmake git ca-certificates zlib1g-dev busybox-static cpio xz-utils ethtool linux-perf \
    && cd /tmp && k=linux-image-$(dpkg --print-architecture) && apt-get install -y --no-install-recommends --download-only $k \
    && dpkg -x /var/cache/apt/archives/linux-image-[0-9]*.deb /guest \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb
