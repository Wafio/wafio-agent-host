#!/bin/bash
# Runs in the container of fetch_modules: unpacks the kernel's modules package and
# copies out the modules the lab needs, decompressed, with their dependencies.
# NAME and OWNER come from the caller; /out holds package.txt of the kernel.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
if [ "$NAME" = debian11 ]; then
  printf "deb http://archive.debian.org/debian bullseye main\ndeb http://archive.debian.org/debian-security bullseye-security main\n" > /etc/apt/sources.list
  rm -f /etc/apt/sources.list.d/*
  apt-get -o Acquire::Check-Valid-Until=false update -q >/dev/null
else
  apt-get update -q >/dev/null
fi
apt-get install -y -q --no-install-recommends kmod zstd xz-utils >/dev/null
pkg=$(awk '/^Package:/{print $2}' /out/package.txt)
ver=$(awk '/^Version:/{print $2}' /out/package.txt)
# Ubuntu keeps the modules in a package of their own; Debian keeps them in the image.
case $NAME in ubuntu*) pkg=linux-modules-${pkg#linux-image-} ;; esac
mkdir -p /tmp/dl /tmp/x && cd /tmp/dl
apt-get download "$pkg=$ver" >/dev/null 2>&1
dpkg-deb -x ./*.deb /tmp/x

declare -A seen
order=()
add() {
  local m=$1 f dep
  [ -z "${seen[$m]:-}" ] || return 0
  seen[$m]=1
  f=$(find /tmp/x \( -name "$m.ko*" -o -name "${m//_/-}.ko*" \) | head -1)
  if [ -z "$f" ]; then echo "module $m is built in or missing in $pkg" >&2; return 0; fi
  case $f in
    *.zst) zstd -dq "$f" -o "/out/modules/$m.ko" ;;
    *.xz) xz -dc "$f" > "/out/modules/$m.ko" ;;
    *) cp "$f" "/out/modules/$m.ko" ;;
  esac
  for dep in $(modinfo -F depends "/out/modules/$m.ko" | tr ',' ' '); do add "$dep"; done
  order+=("$m.ko")
}
for m in veth sch_ingress cls_bpf; do add "$m"; done
printf '%s\n' "${order[@]}" > /out/modules/order.txt
chown -R "$OWNER" /out/modules
