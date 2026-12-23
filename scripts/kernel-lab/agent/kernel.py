"""What the kernel holds for the agent: programs on the interface and maps, read through the bpf system call."""

import ctypes
import errno
import json
import os
import socket
import struct

from harness import sh

SYSCALL = 321  # bpf on x86_64
MAP_LOOKUP, MAP_NEXT_KEY = 1, 4
MAP_NEXT_ID, MAP_BY_ID, INFO_BY_FD, LINK_BY_ID, LINK_NEXT_ID = 12, 14, 15, 30, 31
LINK_TCX = 11
TCX = {46: "tc_ingress", 47: "tc_egress"}
XDP_MODES = {1: "native", 2: "generic", 3: "offload", 4: "multi"}

libc = ctypes.CDLL(None, use_errno=True)


def bpf(command, attributes):
    buffer = ctypes.create_string_buffer(attributes, 128)
    result = libc.syscall(SYSCALL, command, buffer, len(buffer))
    if result < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return result, buffer.raw


def ids(command):
    current = 0
    while True:
        try:
            _, out = bpf(command, struct.pack("III", current, 0, 0))
        except OSError as error:
            if error.errno == errno.ENOENT:
                return
            raise
        current = struct.unpack_from("I", out, 4)[0]
        yield current


def info(by_id, ident, size=128):
    """(fd, info bytes) of a map or link; None when it went away meanwhile."""
    try:
        fd, _ = bpf(by_id, struct.pack("III", ident, 0, 0))
    except OSError:
        return None
    out = ctypes.create_string_buffer(size)
    bpf(INFO_BY_FD, struct.pack("IIQ", fd, size, ctypes.addressof(out)))
    return fd, out.raw


def name_of(raw):
    return raw.split(b"\0", 1)[0].decode()


def attachments(interface):
    """Every program on the interface: {"xdp": mode, "tc_ingress": [...], "tc_egress": [...], "clsact": bool}."""
    index = socket.if_nametoindex(interface)
    link = json.loads(sh("ip", "-j", "-d", "link", "show", "dev", interface))[0]
    xdp = link.get("xdp")
    out = {"xdp": XDP_MODES.get(xdp.get("mode"), "?") if xdp else None, "tc_ingress": [], "tc_egress": []}
    for ident in ids(LINK_NEXT_ID):
        found = info(LINK_BY_ID, ident)
        if not found:
            continue
        os.close(found[0])
        kind, _, _ = struct.unpack_from("III", found[1])
        ifindex, attach = struct.unpack_from("II", found[1], 16)
        if kind == LINK_TCX and ifindex == index and attach in TCX:
            out[TCX[attach]].append("tcx")
    out["clsact"] = "clsact" in sh("tc", "qdisc", "show", "dev", interface)
    if out["clsact"]:
        for side in ("ingress", "egress"):
            for item in json.loads(sh("tc", "-j", "filter", "show", "dev", interface, side) or "[]"):
                handle = (item.get("options") or {}).get("handle")
                what = "filter %s" % handle if handle else "empty %s" % item.get("kind")
                out["tc_" + side].append("%s pref %s" % (what, item.get("pref")))
    return out


def our_maps():
    """(fd, name, type, key size, value size, entries) of every map of the agent."""
    for ident in ids(MAP_NEXT_ID):
        found = info(MAP_BY_ID, ident)
        if not found:
            continue
        fd, raw = found
        kind, _, key_size, value_size, entries, _, name = struct.unpack_from("6I16s", raw)
        name = name_of(name)
        if name.startswith(("wafio_", "trace_")):
            yield fd, name, kind, key_size, value_size, entries
        else:
            os.close(fd)


def shapes():
    """The maps with their sizes, one line per map that exists, so that a map that is not shared shows twice."""
    out = []
    for fd, name, kind, key_size, value_size, entries in our_maps():
        os.close(fd)
        out.append("%s type=%d key=%d value=%d max=%d" % (name, kind, key_size, value_size, entries))
    return sorted(out)


# Names as the kernel keeps them, cut to 15 bytes. The lists compare by key: their values hold load-time clocks.
LISTS = {"wafio_allow4", "wafio_allow6", "wafio_block4", "wafio_block6", "wafio_egress_bl", "wafio_egress_su",
         "wafio_jail", "wafio_cp_endpoi"}
CONFIG = {"wafio_config", "wafio_rate_conf", "wafio_anomaly_c", "wafio_portscan_", "wafio_port_poli",
          "wafio_geo_confi", "wafio_allow_sco"}


def entries(fd, key_size, value_size):
    previous = None
    following = ctypes.create_string_buffer(key_size)
    while True:
        pointer = ctypes.addressof(previous) if previous else 0
        try:
            bpf(MAP_NEXT_KEY, struct.pack("IIQQQ", fd, 0, pointer, ctypes.addressof(following), 0))
        except OSError as error:
            if error.errno == errno.ENOENT:
                return
            raise
        previous = ctypes.create_string_buffer(following.raw, key_size)
        value = ctypes.create_string_buffer(value_size)
        try:
            bpf(MAP_LOOKUP, struct.pack("IIQQQ", fd, 0, ctypes.addressof(previous), ctypes.addressof(value), 0))
        except OSError:
            continue  # gone between the two calls
        yield previous.raw, value.raw


def contents():
    """What the firewall was told: keys of the lists, keys and values of the settings."""
    out = {}
    for fd, name, _, key_size, value_size, limit in our_maps():
        if name in LISTS or name in CONFIG:
            label = "%s/%d/%d" % (name, key_size, value_size)
            found = entries(fd, key_size, value_size)
            if (name, value_size) == ("wafio_port_poli", 32):
                # struct port_policy_val: the action and the expiry, without the hit count and the clock between them.
                found = [(key, value[:8] + value[24:]) for key, value in found]
            if name in CONFIG:
                out[label] = sorted("%s=%s" % (key.hex(), value.hex()) for key, value in found if any(value))
            else:
                out[label] = sorted(key.hex() for key, _ in found)
        os.close(fd)
    return out
