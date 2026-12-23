#!/usr/bin/env python3
"""Runs inside the lab VM, as a unit of its systemd: the same scenarios on the Go agent and on the Rust agent.

Each observation has an expected value where the behaviour is known, and the two agents must show the same unless the
observation says why they may differ. The console lines that start with LAB- are what the host reads.
"""

import os
import shutil
import sys
import time
import traceback

import firewall
import harness
import lifecycle
import net
import runtime
from harness import CERTS, HOST_IF, LAB, ControlPlane, Results, sh, start, stop, write_env


class Lab:
    def __init__(self):
        self.results = Results()
        self.cp = None
        self.peer = None

    def see(self, agent, name, value, want=harness.ANY, known=None):
        self.results.see(agent, name, value, want, known)

    def part(self, agent, name, work):
        """One part of the lab. A part that breaks is a failure, and the next ones still run."""
        started = time.monotonic()
        try:
            work()
        except Exception:
            for line in traceback.format_exc().splitlines():
                print("LAB-INFO " + line, flush=True)
            self.results.fail(agent, "part." + name, traceback.format_exc().strip().splitlines()[-1][:300])
            sh("systemctl", "stop", harness.UNIT, check=False)
        print("LAB-INFO %s %s took %.0f s" % (agent, name, time.monotonic() - started), flush=True)


def prepare():
    """The host as an installer leaves it, plus the programs the scenarios run."""
    for directory in (CERTS, "/etc/wafio/ebpf", "/etc/systemd/system/" + harness.UNIT + ".d", "/var/log/wafio"):
        os.makedirs(directory, exist_ok=True)
    for name in os.listdir(LAB + "/ebpf"):
        shutil.copy(LAB + "/ebpf/" + name, "/etc/wafio/ebpf/" + name)
    shutil.copy(LAB + "/" + harness.UNIT, "/etc/systemd/system/" + harness.UNIT)
    # The lab starts the unit far more often than systemd's start limit allows.
    with open("/etc/systemd/system/%s.d/lab.conf" % harness.UNIT, "w") as out:
        out.write("[Unit]\nStartLimitIntervalSec=0\n")
    sh("systemctl", "daemon-reload")
    python = os.path.realpath(sys.executable)
    for copy in ("/usr/local/bin/lab-victim", "/usr/local/bin/lab-protected", "/usr/sbin/sshd"):
        shutil.copy(python, copy)
        os.chmod(copy, 0o755)
    shutil.copy(os.path.realpath("/bin/sh"), "/usr/local/bin/lab-exec")
    os.chmod("/usr/local/bin/lab-exec", 0o755)
    net.build(HOST_IF)


def agent_run(lab, agent):
    lifecycle.run(lab, agent)

    def firewall_and_runtime():
        harness.install(agent)
        lifecycle.forget()
        write_env("up")
        start()
        lab.part(agent, "firewall", lambda: firewall.run(lab, agent))
        runtime.run(lab, agent)
        stop()

    def denial():
        write_env("up", lsm=True)
        start()

        def see(name, value, want=harness.ANY, known=None):
            lab.see(agent, "enforce." + name, value, want, known)

        runtime.denial(lab, agent, see)
        stop()

    lab.part(agent, "firewall and runtime", firewall_and_runtime)
    lab.part(agent, "denial", denial)


def main():
    began = time.monotonic()
    with open("/sys/kernel/security/lsm") as source:
        lsm = source.read()
    print("LAB-BEGIN kernel=%s systemd=%s lsm=%s" % (os.uname().release, sh("systemctl", "--version").split()[1], lsm),
          flush=True)
    lab = Lab()
    prepare()
    lab.cp = ControlPlane()
    lab.peer = net.Peer()
    agents = [agent for agent in ("go", "rust") if os.path.exists("%s/bin/%s" % (LAB, agent))]
    for agent in agents:
        print("LAB-INFO agent %s" % agent, flush=True)
        agent_run(lab, agent)
    if agents == ["go", "rust"]:
        def see(name, value, want=harness.ANY, known=None):
            lab.see("rust", "upgrade." + name, value, want, known)

        lab.part("rust", "upgrade and rollback", lambda: lifecycle.upgrade(lab, see))
    bad = lab.results.report()
    print("LAB-END bad=%d seconds=%.0f" % (bad, time.monotonic() - began), flush=True)


if __name__ == "__main__":
    try:
        main()
    finally:
        # The console log keeps what both agents logged.
        sys.stdout.flush()
        os.system("journalctl -u %s -o short-monotonic --no-pager | sed 's/^/LAB-LOG /'" % harness.UNIT)
        os.system("systemctl poweroff --force --force")
