"""Start, stop, crash, restart, restore, upgrade and rollback: what stays on the interface and in the traffic."""

import glob
import json
import os
import re
import stat
import time

import kernel
import net
from harness import (ANY, HOST_IF, LAB, PIN_DIR, STATE_DIR, STATE_FILE, cursor, get, healthy, install, journal,
                     main_pid, messages, port_rule, restart, sh, show, start, state, stop, wait_until, write_env, UNIT)

HOST, PEER = net.HOST, net.PEER

# Six probes: inbound from a plain source, from a listed one, to a closed port, from a source the second policy
# lists, then outbound to a plain address and to a listed one.
ENFORCED = "YnnYYn"
ENFORCED_SECOND = "YnnnYn"
OPEN = "YYYYYY"
DETACHED = {"xdp": None, "tc_ingress": [], "tc_egress": [], "clsact": False}
ONLY_CONFIGURED = "the Go agent restores the saved firewall only when a control plane is configured"

RULES = [port_rule(22, "tcp", "allow"), port_rule(8080, "tcp", "allow")]


def policy():
    return state(block=[PEER[3]], ports=RULES, ingress="deny", egress=[PEER[7]])


def second_policy():
    return state(block=[PEER[3], PEER[6]], ports=RULES, ingress="deny", egress=[PEER[7]])


def fingerprint(lab):
    results = lab.peer("many", [["tcp", PEER[2], HOST, 8080], ["tcp", PEER[3], HOST, 8080],
                                ["tcp", PEER[2], HOST, 9999], ["tcp", PEER[6], HOST, 8080]])
    results += [net.tcp(None, PEER[2], 8081), net.tcp(None, PEER[7], 8081)]
    return "".join("Y" if passed else "n" for passed in results)


def pins():
    try:
        return sorted(os.listdir(PIN_DIR))
    except FileNotFoundError:
        return []


def forget():
    """Removes the saved firewall, wherever an agent may have put it."""
    for path in glob.glob(STATE_DIR + "/*") + glob.glob("/run/wafio*/*firewall-last-good*"):
        os.unlink(path)


def saved():
    try:
        with open(STATE_FILE) as source:
            record = json.load(source)
    except FileNotFoundError:
        return "no record"
    return {"mode": "%o" % stat.S_IMODE(os.stat(STATE_FILE).st_mode), "keys": sorted(record),
            "state_keys": sorted(record.get("ebpf_state") or {})}


def one_each(attached):
    """One XDP program and one program on each TC hook, nothing doubled."""
    hooks = [[item for item in attached[side] if not item.startswith("empty")] for side in ("tc_ingress", "tc_egress")]
    return attached["xdp"] is not None and [len(items) for items in hooks] == [1, 1]


def bare_interface():
    """Neither agent removes a clsact qdisc it did not add, such as one left by a killed run."""
    sh("tc", "qdisc", "del", "dev", HOST_IF, "clsact", check=False)


def crash():
    """SIGKILL, then what is left until the unit's own restart, which the caller waits for."""
    before = int(show("NRestarts"))
    pid = main_pid()
    sh("systemctl", "kill", "-s", "KILL", UNIT)
    wait_until("the killed agent to go", lambda: main_pid() != pid)
    return before


def restarted(before):
    wait_until("the restart by systemd",
               lambda: int(show("NRestarts")) > before and main_pid() != 0 and healthy(), timeout=90)


def binary_of(agent):
    """Whether the running process is that agent."""
    return os.path.getsize("/proc/%d/exe" % main_pid()) == os.path.getsize("%s/bin/%s" % (LAB, agent))


def startup_lines(since):
    wanted = ("protected-process self-check", "eBPF map sizing:", "protected-process set:", "kernel firewall active",
              "runtime security tracing active")
    lines = []
    for line in messages(journal(since)):
        if any(part in line for part in wanted):
            lines.append(re.sub(r"\d+", "N", line))
    return sorted(set(lines))


def boot(lab, agent, see):
    """The first start of a host that has no control plane and no saved firewall."""
    stop()
    install(agent)
    bare_interface()
    forget()
    write_env("none")
    since = cursor()
    start()
    see("boot.active", show("ActiveState"), "active")
    see("boot.attached", kernel.attachments(HOST_IF))
    see("boot.traffic", fingerprint(lab), OPEN)
    see("boot.tracing", get("/api/ebpf/trace/status")["running"], True)
    see("boot.firewall", get("/api/ebpf/status").get("running"))
    see("boot.log", startup_lines(since))
    stop()


def cycle(lab, agent, see):
    stop()
    install(agent)
    forget()
    write_env("up")
    start()
    lab.cp.apply(policy())
    see("enforced", fingerprint(lab), ENFORCED)
    see("attached", kernel.attachments(HOST_IF))
    see("pins_running", pins())
    see("record", saved())

    stop()
    see("stop.attached", kernel.attachments(HOST_IF), DETACHED)
    see("stop.pins", pins())
    see("stop.traffic", fingerprint(lab), OPEN)

    write_env("dead")
    start()
    see("restore.control_plane_unreachable", fingerprint(lab), ENFORCED)
    stop()
    write_env("none")
    start()
    see("restore.control_plane_unconfigured", fingerprint(lab), known=ONLY_CONFIGURED)
    stop()

    write_env("dead")
    start()
    before = crash()
    time.sleep(0.3)
    see("crash.gap.attached", kernel.attachments(HOST_IF))
    see("crash.gap.traffic", fingerprint(lab))
    restarted(before)
    see("crash.restored", fingerprint(lab), ENFORCED)
    see("crash.one_program_per_hook", one_each(kernel.attachments(HOST_IF)), True)
    restart()
    see("restart.restored", fingerprint(lab), ENFORCED)
    see("restart.one_program_per_hook", one_each(kernel.attachments(HOST_IF)), True)
    stop()
    see("restart.stop_after_a_crash", kernel.attachments(HOST_IF))


def replace(agent, killed):
    """Installs agent over the running one. The control plane is out of reach while it starts, so what it enforces
    comes from the file the other agent saved."""
    write_env("dead")
    install(agent)
    if killed:
        restarted(crash())
    else:
        restart()
    if not binary_of(agent):
        raise RuntimeError("the running process is not the %s agent" % agent)


def reconnect(lab, document):
    write_env("up")
    restart()
    lab.cp.apply(document)


def upgrade(lab, see):
    """From a running Go agent to the Rust agent and back: stopped by the installer, then killed."""
    for killed in (False, True):
        how = "killed." if killed else "stopped."
        stop()
        bare_interface()
        forget()
        install("go")
        write_env("up")
        restart()
        lab.cp.apply(policy())
        see(how + "go_enforces", fingerprint(lab), ENFORCED)

        replace("rust", killed)
        see(how + "rust_restores", fingerprint(lab), ENFORCED)
        see(how + "rust_one_program_per_hook", one_each(kernel.attachments(HOST_IF)), True)
        see(how + "rust_pins", pins(), [])
        reconnect(lab, second_policy())
        see(how + "rust_takes_a_policy", fingerprint(lab), ENFORCED_SECOND)

        replace("go", killed)
        see(how + "go_restores_what_rust_saved", fingerprint(lab), ENFORCED_SECOND)
        see(how + "go_one_program_per_hook", one_each(kernel.attachments(HOST_IF)), True)
        reconnect(lab, policy())
        see(how + "go_takes_a_policy", fingerprint(lab), ENFORCED)
        stop()
        left = kernel.attachments(HOST_IF)
        # After a kill the qdisc stays: neither agent added it.
        see(how + "qdisc_left", left.pop("clsact"), *(() if killed else (False,)))
        see(how + "programs_left", left, {"xdp": None, "tc_ingress": [], "tc_egress": []})


def run(lab, agent):
    def under(prefix):
        def see(name, value, want=ANY, known=None):
            lab.see(agent, prefix + name, value, want, known)

        return see

    lab.part(agent, "boot", lambda: boot(lab, agent, under("life.")))
    lab.part(agent, "stop, crash and restart", lambda: cycle(lab, agent, under("life.")))
