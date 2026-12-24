# QEMU and a static busybox: boots a distribution kernel with a small initramfs
# that runs the kernel tests of internal/ebpf (run.sh). nft translates addresses
# for the container scenario, dmsetup makes a slow disk for the kill scenario.
FROM debian:12-slim
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      qemu-system-x86 busybox-static cpio gzip ca-certificates nftables e2fsprogs dmsetup \
 && rm -rf /var/lib/apt/lists/*
