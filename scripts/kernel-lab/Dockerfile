# The OpenSSH server and client of Debian 13 with its PAM, for the SSH scenario:
# the server programs on an ext4 disk that the test mounts where a host has
# them, the rest as files of the initramfs.
FROM debian:13-slim AS ssh
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      openssh-server openssh-client openssl e2fsprogs
RUN set -e; mkdir -p /disk/sbin /disk/openssh /ssh/sshlab; \
    cp -a /usr/sbin/sshd /usr/sbin/unix_chkpwd /disk/sbin/; cp -a /usr/lib/openssh/. /disk/openssh/; \
    cp /usr/bin/ssh /usr/bin/sftp /usr/bin/bash /ssh/sshlab/; \
    ssh-keygen -q -t ed25519 -N "" -f /ssh/sshlab/host; ssh-keygen -q -t ed25519 -N "" -f /ssh/sshlab/key; \
    openssl passwd -6 lab-pw > /ssh/sshlab/hash; \
    cp -a --parents /usr/lib/x86_64-linux-gnu/security /etc/pam.d /etc/security /etc/login.defs /ssh/; \
    for f in /disk/sbin/* /disk/openssh/* /ssh/sshlab/ssh /ssh/sshlab/sftp /ssh/sshlab/bash /usr/lib/x86_64-linux-gnu/security/*.so; do \
      ldd "$f" 2>/dev/null || true; done | grep -o "/[^ ]*\.so[^ :]*" | sort -u | xargs -I{} cp -L --parents {} /ssh/; \
    truncate -s 32M /ssh/ssh.ext4; mke2fs -q -t ext4 -O ^has_journal -d /disk /ssh/ssh.ext4

# QEMU and a static busybox: boots a distribution kernel with a small initramfs
# that runs the kernel tests of internal/ebpf (run.sh). nft translates addresses
# for the container scenario, dmsetup makes a slow disk for the kill scenario.
# package.tar.gz, the files of a package with set-ID programs, is unpacked by the user namespace test.
FROM debian:12-slim
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      qemu-system-x86 busybox-static cpio gzip ca-certificates nftables e2fsprogs dmsetup \
 && apt-get download -q mount && dpkg-deb --fsys-tarfile mount_*.deb | gzip > /package.tar.gz && rm mount_*.deb \
 && rm -rf /var/lib/apt/lists/*
COPY --from=ssh /ssh /ssh
