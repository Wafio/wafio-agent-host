# Sourced by the lab runners: fetches a distribution kernel, and its modules, once into
# $cache. The caller sets $cache.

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

# fetch <name>: the newest generic kernel image of a release, from its own archive.
fetch() {
  local name=$1 base
  base=$(base_image "$name") || return 2
  [ -s "$cache/$name/vmlinuz" ] && return 0
  mkdir -p "$cache/$name"
  echo "kernel-lab: fetching the $name kernel" >&2
  docker run --rm -v "$cache/$name":/out -e NAME="$name" -e OWNER="$(id -u):$(id -g)" "$base" bash -c '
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
    dpkg-deb -x ./*.deb /tmp/x
    cp /tmp/x/boot/vmlinuz-* /out/vmlinuz
    chown -R "$OWNER" /out' || { rm -rf "${cache:?}/$name"; return 1; }
}

# fetch_modules <name>: veth, sch_ingress and cls_bpf of a fetched kernel, unpacked into
# $cache/<name>/modules with order.txt naming them dependencies first. The guest is a
# busybox initramfs without a module tree, so the lab inserts them with insmod.
fetch_modules() {
  local name=$1 base
  base=$(base_image "$name") || return 2
  [ -s "$cache/$name/modules/order.txt" ] && return 0
  [ -s "$cache/$name/package.txt" ] || { echo "fetch the $name kernel first" >&2; return 1; }
  mkdir -p "$cache/$name/modules"
  echo "lab: fetching the $name kernel modules" >&2
  docker run --rm --tmpfs /tmp:size=2g -v "$cache/$name":/out -v "$(dirname "${BASH_SOURCE[0]}")/modules.sh":/modules.sh:ro \
    -e NAME="$name" -e OWNER="$(id -u):$(id -g)" "$base" bash /modules.sh || { rm -rf "${cache:?}/$name/modules"; return 1; }
}
