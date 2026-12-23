"""Tracing and enforcement: every kind of event, an alert, a kill, a kernel kill, a denial, the protected processes,
and the local API with both of its tokens."""

import glob
import grp
import json
import os
import stat
import subprocess
import sys
import time

from harness import (ANY, JAIL_TOKEN_FILE, LAB, TOKEN_FILE, api, get, main_pid, read_token, sh, state, wait_until)
import net

PROCS = LAB + "/procs.py"


class Proc:
    """A process under one binary that does a call when asked."""

    def __init__(self, binary, *args):
        self.proc = subprocess.Popen([binary, PROCS, "serve", *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     text=True)
        if self.proc.stdout.readline().strip() != "ready":
            raise RuntimeError(binary + " did not start")

    def ask(self, request):
        """The answer, or "" when the process is gone."""
        try:
            self.proc.stdin.write(request + "\n")
            self.proc.stdin.flush()
            return self.proc.stdout.readline().strip()
        except (BrokenPipeError, ValueError):
            return ""

    def fate(self, wait=2.0):
        """"alive", or how it ended."""
        try:
            code = self.proc.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            return "alive"
        return "signal %d" % -code if code < 0 else "exit %d" % code

    def end(self):
        self.proc.kill()
        self.proc.wait()


def policy(ident, name, events, action, filename="", comm="", kernel=False):
    return {"id": ident, "name": name, "enabled": True, "event_types": events, "min_severity": "info",
            "match_comm": comm, "match_comm_mode": "word", "match_filename": filename, "action": action,
            "kill_acknowledged": True, "kernel_enforce": kernel, "kernel_enforce_requested": kernel}


def events(lab, agent, see):
    types = [kind["name"] for kind in get("/api/ebpf/trace/types")]
    see("kinds.listed", types)
    # What the run of the other agent left. Some kernels refuse to open a file of another user in /tmp.
    for path in glob.glob("/tmp/lab-*"):
        if os.path.isfile(path):
            os.unlink(path)
    output = sh(sys.executable, PROCS, "act")
    pids = set(json.loads(output.splitlines()[-1])["pids"])
    time.sleep(1.5)
    mine = [r for r in get("/api/ebpf/trace/events?limit=5000") if r["pid"] in pids]
    seen = {r["event_name"] for r in mine}
    for name in types:
        see("kinds." + name, name in seen, True)
    marked = set()
    for record in mine:
        path = record.get("filename", "")
        if "lab-" in path or record.get("port") in (7001, 7003, 7004):
            marked.add("%s %s %s port=%s addr=%s" % (record["event_name"], record["severity_name"], path,
                                                     record.get("port", 0), record.get("addr", "")))
    see("details", sorted(marked))
    see("keys", sorted({key for record in mine for key in record}))


def status(see):
    trace = get("/api/ebpf/trace/status")
    for name in ("running", "enforcement", "probes", "expected_probes", "lsm_state", "protected_kernel_set",
                 "ringbuf_size_mb", "termination_mode", "userspace_kill_supported", "correlation_rules"):
        see("status." + name, trace.get(name))
    see("status.missing_probes", sorted(trace.get("missing_probes") or {}))
    see("status.probe_names", sorted(trace.get("probe_names") or []))
    see("status.keys", sorted(trace))
    firewall = get("/api/ebpf/status")
    see("status.firewall_keys", sorted(firewall))


SENT_ROWS = "the Go agent takes rows out of its local log when it sends them; the Rust agent keeps them"


def log_of(name):
    """What the enforcement log says under one policy name, without times and process IDs."""
    rows = set()
    for row in get("/api/ebpf/trace/enforcement-log?limit=500"):
        if row["policy_name"] == name:
            event = row["event"]
            rows.add("%s success=%s mode=%s comm=%s event=%s reason=%s outcome=%s" % (
                row["action"], row["success"], row["mode"], event.get("comm"), event.get("event_name"),
                row.get("failure_reason", ""), event.get("signal_outcome", "")))
    return sorted(rows)


def enforcement(lab, agent, see):
    for path in ("/tmp/lab-alert", "/tmp/lab-kill"):
        open(path, "w").close()
    protected = Proc("/usr/local/bin/lab-protected")
    sshd = Proc("/usr/sbin/sshd", "22")
    victim = Proc("/usr/local/bin/lab-victim")
    # Past one refresh of the protected set, which the kernel kill paths read.
    time.sleep(6)
    lab.cp.apply({"trace_policies": [
        policy(1, "lab-alert", ["openat"], "alert", filename="/tmp/lab-alert"),
        policy(2, "lab-kill", ["openat"], "kill", filename="/tmp/lab-kill"),
        policy(3, "lab-journal", ["openat"], "kill", comm="systemd-journal"),
    ]})
    time.sleep(0.5)
    victim.ask("open /tmp/lab-alert")
    victim.ask("open /tmp/lab-kill")
    see("kill.victim", victim.fate(), "signal 9")
    see("kill.protected_path_answer", protected.ask("open /tmp/lab-kill"), "ok")
    see("kill.protected_path", protected.fate(1.0), "alive")
    see("kill.protected_name_answer", sshd.ask("open /tmp/lab-kill"), "ok")
    see("kill.protected_name", sshd.fate(1.0), "alive")
    journal = sh("systemctl", "show", "-p", "MainPID", "--value", "systemd-journald").strip()
    agent_pid = main_pid()
    sh("journalctl", "--rotate")  # makes journald open files under the kill rule
    time.sleep(1.5)
    see("kill.journald_survives",
        sh("systemctl", "show", "-p", "MainPID", "--value", "systemd-journald").strip() == journal, True)
    see("kill.agent_survives", main_pid() == agent_pid, True)
    see("alert.log", log_of("lab-alert"), known=SENT_ROWS)
    see("kill.log", log_of("lab-kill"), known=SENT_ROWS)
    see("kill.log_has_victim", any("success=True" in row for row in log_of("lab-kill")), known=SENT_ROWS)

    second = Proc("/usr/local/bin/lab-victim")
    lab.cp.apply({"trace_policies": [policy(4, "lab-kernel", ["memfd_create"], "kill", kernel=True)]})
    time.sleep(0.5)
    second.ask("memfd")
    see("kernelkill.victim", second.fate(), "signal 9")
    see("kernelkill.protected_path", (protected.ask("memfd"), protected.fate(0.5)), ("ok", "alive"))
    see("kernelkill.protected_name", (sshd.ask("memfd"), sshd.fate(0.5)), ("ok", "alive"))
    time.sleep(1)
    see("kernelkill.log_mode", sorted({row.split(" mode=")[1].split(" ")[0] for row in log_of("lab-kernel")}),
        known=SENT_ROWS)
    lab.cp.apply({"trace_policies": []})
    time.sleep(0.5)
    third = Proc("/usr/local/bin/lab-victim")
    see("removed_policy.harmless", (third.ask("open /tmp/lab-kill"), third.fate(1.0)), ("ok", "alive"))
    for proc in (protected, sshd, third):
        proc.end()


def denial(lab, agent, see):
    """With the LSM switch on, a kill policy also refuses the operation where the kernel runs BPF-LSM."""
    with open("/sys/kernel/security/lsm") as source:
        has_lsm = "bpf" in source.read().split(",")
    see("lsm.kernel_runs_it", has_lsm, True)
    for path in ("/tmp/lab-lsm-victim", "/tmp/lab-lsm-protected"):
        open(path, "w").close()
    protected = Proc("/usr/local/bin/lab-protected")
    time.sleep(6)
    lab.cp.apply({"trace_policies": [policy(5, "lab-deny", ["unlink"], "kill", filename="/tmp/lab-lsm-")]})
    time.sleep(0.5)
    victim = Proc("/usr/local/bin/lab-victim")
    answer = victim.ask("unlink /tmp/lab-lsm-victim")
    see("lsm.victim", victim.fate(), "signal 9")
    see("lsm.victim_answer", answer)
    see("lsm.file_survives", os.path.exists("/tmp/lab-lsm-victim"), has_lsm)
    see("lsm.protected", (protected.ask("unlink /tmp/lab-lsm-protected"), protected.fate(0.5)))
    see("lsm.protected_survives", protected.fate(0.1) == "alive", True)
    time.sleep(1)
    trace = get("/api/ebpf/trace/status")
    see("lsm.state", trace.get("lsm_state"))
    see("lsm.policy_ids", trace.get("lsm_policy_ids"))
    see("lsm.denied", (trace.get("lsm_denied") or 0) + (trace.get("lsm_denied_killed") or 0) > 0, has_lsm)
    see("lsm.log", log_of("lab-deny"), known=SENT_ROWS)
    lab.cp.apply({"trace_policies": []})
    protected.end()


def file_mode(path):
    try:
        info = os.stat(path)
    except FileNotFoundError:
        return "absent"
    return "%o %s" % (stat.S_IMODE(info.st_mode), grp.getgrgid(info.st_gid).gr_name)


NO_JAIL = "the Go agent has no jail token"


def local_api(lab, agent, see):
    lab.cp.apply(state())
    full, jail = read_token(), read_token(JAIL_TOKEN_FILE)
    see("api.token_file", file_mode(TOKEN_FILE), "640 wafio")
    see("api.jail_token_file", file_mode(JAIL_TOKEN_FILE), known=NO_JAIL)
    see("api.healthz_open", api("/healthz", token=None), (200, {"ok": True}))
    see("api.no_token", api("/api/ebpf/status", token=None)[0], 401)
    see("api.wrong_token", api("/api/ebpf/status", token="0" * 64)[0], 401)
    see("api.full_token", api("/api/ebpf/status", token=full)[0], 200)
    peer = lab.peer
    push = {"origin": "jail", "entries": [{"ip": net.PEER[6], "ttl_ms": 30000}]}
    if jail:
        see("api.jail_read", api("/api/ebpf/status", token=jail)[0], 401, known=NO_JAIL)
        see("api.jail_other_write", api("/api/ebpf/blocklist", "POST", {"entries": push["entries"]}, token=jail)[0],
            401, known=NO_JAIL)
        see("api.jail_push", api("/api/ebpf/blocklist", "POST", push, token=jail)[0], 200, known=NO_JAIL)
        see("api.jail_push_drops", peer("tcp", net.PEER[6], net.HOST, 8080), False, known=NO_JAIL)
    else:
        for name in ("jail_read", "jail_other_write", "jail_push", "jail_push_drops"):
            see("api." + name, "no jail token", known=NO_JAIL)
    # A block and its removal with the full token.
    block = {"entries": [{"ip": net.PEER[5]}]}
    see("api.full_push", api("/api/ebpf/blocklist", "POST", block, token=full)[0], 200)
    see("api.full_push_drops", peer("tcp", net.PEER[5], net.HOST, 8080), False)
    see("api.full_delete", api("/api/ebpf/blocklist", "DELETE", block)[0], 200)
    see("api.deleted_passes", peer("tcp", net.PEER[5], net.HOST, 8080), True)
    # What the WAF agent does today: a jail entry with the full token.
    see("api.full_jail_push", api("/api/ebpf/blocklist", "POST", push, token=full)[0], 200)
    see("api.full_jail_push_drops", peer("tcp", net.PEER[6], net.HOST, 8080), False)


def run(lab, agent):
    def under(prefix):
        def see(name, value, want=ANY, known=None):
            lab.see(agent, prefix + name, value, want, known)

        return see

    lab.cp.apply(state())
    lab.part(agent, "events", lambda: events(lab, agent, under("trace.")))
    lab.part(agent, "status", lambda: status(under("trace.")))
    lab.part(agent, "enforcement", lambda: enforcement(lab, agent, under("enforce.")))
    lab.part(agent, "local API", lambda: local_api(lab, agent, under("")))
