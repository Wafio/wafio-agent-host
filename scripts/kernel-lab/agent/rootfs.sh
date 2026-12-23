#!/bin/bash
# Runs in a container of the distribution: writes the userland of the lab VM to /out/userland.cpio.gz. NAME and
# OWNER come from the caller.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
if [ "$NAME" = debian11 ]; then
  printf "deb http://archive.debian.org/debian bullseye main\ndeb http://archive.debian.org/debian-security bullseye-security main\n" > /etc/apt/sources.list
  rm -f /etc/apt/sources.list.d/*
  apt-get -o Acquire::Check-Valid-Until=false update -q >/dev/null
else
  apt-get update -q >/dev/null
fi
apt-get install -y -q --no-install-recommends systemd python3 iproute2 cpio >/dev/null
groupadd --system wafio
echo 0123456789abcdef0123456789abcdef > /etc/machine-id
# No console logins, no first-boot questions, no network daemons and no timed jobs beside the scenarios.
for unit in serial-getty@ttyS0.service getty@tty1.service console-getty.service systemd-firstboot.service \
  systemd-networkd.service systemd-networkd.socket systemd-networkd-wait-online.service systemd-resolved.service \
  timers.target; do
  ln -sf /dev/null "/etc/systemd/system/$unit"
done
rm -rf /var/lib/apt/lists/* /var/cache/apt/* /usr/share/doc /usr/share/man /usr/share/locale /tmp/*
# /.dockerenv would make systemd believe it runs in a container.
cd /
find . -xdev ! -path ./.dockerenv | cpio -o -H newc --quiet | gzip -1 > /out/userland.cpio.gz.new
chown "$OWNER" /out/userland.cpio.gz.new
mv /out/userland.cpio.gz.new /out/userland.cpio.gz
