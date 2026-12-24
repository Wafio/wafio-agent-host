# QEMU and a static busybox: boots a distribution kernel with a small initramfs
# that runs the kernel tests of internal/ebpf (run.sh). nft translates addresses
# for the container scenario, dmsetup makes a slow disk for the kill scenario.
# package.tar.gz, the files of a package with set-ID programs, is unpacked by the user namespace test.
FROM debian:12-slim
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      qemu-system-x86 busybox-static cpio gzip ca-certificates nftables e2fsprogs dmsetup \
 && apt-get download -q mount && dpkg-deb --fsys-tarfile mount_*.deb | gzip > /package.tar.gz && rm mount_*.deb \
 && rm -rf /var/lib/apt/lists/*
