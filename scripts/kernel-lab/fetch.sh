# Sourced by the lab runners: fetches a distribution kernel and its modules once into
# $cache. The caller sets $cache.

mods='veth sch_ingress cls_bpf nft_chain_nat nft_masq nft_nat nf_conntrack_netlink bridge bonding macvlan dummy can_raw loop ext4 overlay dm_delay'

# base_image <name>: the container image whose archive carries the kernel.
base_image() {
  case $1 in
    debian11) echo debian:11 ;;
    ubuntu2204) echo ubuntu:22.04 ;;
    debian12) echo debian:12-slim ;;
    ubuntu2404) echo ubuntu:24.04 ;;
    debian13) echo debian:13-slim ;;
    ubuntu2604) echo ubuntu:26.04 ;;
    *) echo "unknown kernel $1 (debian11 ubuntu2204 debian12 ubuntu2404 debian13 ubuntu2604)" >&2; return 2 ;;
  esac
}

# fetch <name>: the newest generic kernel image of a release, from its own
# archive, with the modules the scenarios need (veth, TC before 6.6, address
# translation, bridge, bond, macvlan), can_raw for a second raw_sendmsg beside the kernel's,
# loop and ext4 for a file system with inode generations, overlay, dm_delay for a slow
# disk, and order.txt, which names them dependencies first.
fetch() {
  local name=$1 base
  base=$(base_image "$name") || return 2
  [ -s "$cache/$name/vmlinuz" ] && [ "$(cat "$cache/$name/modules.txt" 2>/dev/null)" = "$mods" ] && return 0
  mkdir -p "$cache/$name"
  echo "kernel-lab: fetching the $name kernel" >&2
  docker run --rm -v "$cache/$name":/out -e NAME="$name" -e MODS="$mods" -e OWNER="$(id -u):$(id -g)" "$base" bash -c '
    set -euo pipefail
    export DEBIAN_FRONTEND=noninteractive
    # Debian 11 left the main mirrors at the end of its LTS.
    if [ "$NAME" = debian11 ]; then
      printf "deb http://archive.debian.org/debian bullseye main\ndeb http://archive.debian.org/debian-security bullseye-security main\n" > /etc/apt/sources.list
      rm -f /etc/apt/sources.list.d/*
      apt-get -o Acquire::Check-Valid-Until=false update -q >/dev/null
    else
      apt-get update -q >/dev/null
    fi
    case $NAME in ubuntu*) meta=linux-image-generic ;; *) meta=linux-image-amd64 ;; esac
    pkg=$(apt-cache depends "$meta" | awk "/Depends: linux-image-[0-9]/{print \$2; exit}")
    [ -n "$pkg" ] || { echo "no kernel package behind $meta" >&2; exit 1; }
    mkdir -p /tmp/dl && cd /tmp/dl && apt-get download "$pkg" >/dev/null 2>&1
    dpkg-deb -f ./*.deb Package Version > /out/package.txt
    # Ubuntu keeps the modules in a package of their own.
    case $NAME in ubuntu*) apt-get download "${pkg/image/modules}" >/dev/null 2>&1 ;; esac
    for deb in ./*.deb; do dpkg-deb -x "$deb" /tmp/x; done
    cp /tmp/x/boot/vmlinuz-* /out/vmlinuz
    apt-get install -y -q --no-install-recommends kmod xz-utils zstd >/dev/null 2>&1
    [ -d /tmp/x/lib ] || ln -s usr/lib /tmp/x/lib
    release=$(ls /tmp/x/lib/modules)
    depmod -b /tmp/x "$release"
    mkdir -p /out/modules
    for m in $MODS; do
      modprobe -d /tmp/x -S "$release" --show-depends "$m"
    done > /tmp/depends
    awk "\$1 == \"insmod\" && !seen[\$2]++ {print \$2}" /tmp/depends | while read -r f; do
      m=$(basename "$f" | sed "s/\.ko.*//").ko
      case $f in
        *.ko) cp "$f" "/out/modules/$m" ;;
        *.xz) xz -dc "$f" > "/out/modules/$m" ;;
        *.zst) zstd -dcq "$f" > "/out/modules/$m" ;;
      esac
      echo "$m"
    done > /tmp/order
    cp /tmp/order /out/modules/order.txt
    printf %s "$MODS" > /out/modules.txt
    chown -R "$OWNER" /out' || { rm -rf "${cache:?}/$name"; return 1; }
}
