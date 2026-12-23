"""Shared by the scenarios of the agent lab: results, the unit, the control plane and the local API."""

import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request

LAB = "/lab"
UNIT = "wafio-host-agent.service"
BINARY = "/usr/local/bin/wafio-host-agent"
ENV_FILE = "/etc/wafio/host-agent.env"
STATE_DIR = "/var/lib/wafio-host-agent"
STATE_FILE = STATE_DIR + "/firewall-last-good.json"
TOKEN_FILE = "/run/wafio/host-agent.token"
JAIL_TOKEN_FILE = "/run/wafio/host-agent-jail.token"
PIN_DIR = "/sys/fs/bpf/wafio"
CERTS = "/etc/wafio/certs/host"
API = "http://127.0.0.1:18089"
ADMIN = "http://127.0.0.1:9091"
HOST_IF = "wl0"

ANY = object()


class Results:
    """What each agent showed, by observation name, in the order first seen."""

    def __init__(self):
        self.names = []
        self.want = {}
        self.known = {}
        self.seen = {}

    def see(self, agent, name, value, want=ANY, known=None):
        """Records one observation. want is the expected value; known says why the two agents may differ."""
        if name not in self.want:
            self.names.append(name)
            self.want[name] = ANY
        if want is not ANY:
            self.want[name] = want
        if known:
            self.known[name] = known
        self.seen[(agent, name)] = value
        print("LAB-SEE %s %s %s" % (agent, name, json.dumps(value, sort_keys=True, default=str)), flush=True)

    def fail(self, agent, name, detail):
        self.see(agent, name, "error: " + detail, want="no error")

    def report(self):
        """One line per observation; returns how many of the Rust agent failed or differ without a reason."""
        bad = 0
        for name in self.names:
            has_rust = ("rust", name) in self.seen
            has_go = ("go", name) in self.seen
            rust = self.seen.get(("rust", name))
            go = self.seen.get(("go", name))
            want = self.want[name]
            differs = has_rust and has_go and rust != go
            if has_rust and want is not ANY and rust != want:
                verdict = "FAIL"
            elif differs:
                verdict = "KNOWN" if name in self.known else "DIFF"
            elif has_go and want is not ANY and go != want:
                verdict = "GO" if has_rust else "GO-ONLY"
            elif not has_rust:
                verdict = "GO-ONLY"
            else:
                verdict = "PASS"
            bad += verdict in ("FAIL", "DIFF")
            if differs and isinstance(rust, (dict, list)) and isinstance(go, type(rust)):
                line = "LAB-CHECK %s %s differ=%s" % (verdict, name, short(difference(rust, go)))
            else:
                line = "LAB-CHECK %s %s rust=%s" % (verdict, name, short(rust) if has_rust else "-")
                if has_go:
                    line += " go=%s" % short(go)
            if want is not ANY:
                line += " want=%s" % short(want)
            if verdict == "KNOWN":
                line += " (%s)" % self.known[name]
            print(line, flush=True)
        return bad


def difference(rust, go):
    """Where two lists or objects differ."""
    if isinstance(rust, dict) and isinstance(go, dict):
        keys = sorted(set(rust) | set(go))
        return {key: difference(rust.get(key), go.get(key)) for key in keys if rust.get(key) != go.get(key)}
    if isinstance(rust, list) and isinstance(go, list):
        return {"rust only": [x for x in rust if x not in go], "go only": [x for x in go if x not in rust]}
    return {"rust": rust, "go": go}


def short(value):
    text = json.dumps(value, sort_keys=True, default=str)
    return text if len(text) <= 400 else text[:400] + "..."


def sh(*args, check=True, timeout=90):
    done = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and done.returncode:
        raise RuntimeError("%s: status %d: %s" % (" ".join(args), done.returncode, (done.stderr or done.stdout).strip()))
    return done.stdout


def wait_until(what, probe, timeout=30.0, pause=0.05):
    """Polls probe until it returns something true, and returns that."""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            last = probe()
        except Exception as error:  # the thing polled is often not there yet
            last = None
            why = error
        else:
            why = "still %r" % (last,)
        if last:
            return last
        time.sleep(pause)
    raise RuntimeError("timed out after %.0f s waiting for %s (%s)" % (timeout, what, why))


# --- the unit ---------------------------------------------------------------


def install(agent):
    """Replaces the installed binary the way an installer does: a rename over it."""
    fresh = BINARY + ".new"
    shutil.copyfile("%s/bin/%s" % (LAB, agent), fresh)
    os.chmod(fresh, 0o755)
    os.replace(fresh, BINARY)


def write_env(cp="up", lsm=False, extra=()):
    """cp: "up", "dead" (configured, nothing listens) or "none" (not configured)."""
    lines = [
        "WAFIO_AGENT_NAME=lab-host",
        "WAFIO_HOST_KEY=lab-host-key",
        "WAFIO_INTERFACE=" + HOST_IF,
        "WAFIO_EBPF_XDP_OBJ=/etc/wafio/ebpf/wafio_xdp.o",
        "WAFIO_EBPF_TC_OBJ=/etc/wafio/ebpf/wafio_tc.o",
        "WAFIO_TRACE_OBJ=/etc/wafio/ebpf/wafio_trace.o",
        "WAFIO_GEOIP_DB=",
        "WAFIO_LOCAL_API_TOKEN_GROUP=wafio",
        "WAFIO_LOCAL_API_JAIL_TOKEN_GROUP=wafio",
        "WAFIO_PROTECTED_EXE_PATHS=/usr/local/bin/lab-protected",
    ]
    if cp != "none":
        lines += [
            "WAFIO_GRPC_SERVER=127.0.0.1:" + ("9090" if cp == "up" else "9"),
            "WAFIO_GRPC_CLIENT_CERT=%s/client.crt" % CERTS,
            "WAFIO_GRPC_CLIENT_KEY=%s/client.key" % CERTS,
            "WAFIO_GRPC_CA_CERT=%s/ca.crt" % CERTS,
        ]
    if lsm:
        lines.append("WAFIO_LSM_DENY=true")
    lines += list(extra)
    with open(ENV_FILE, "w") as out:
        out.write("\n".join(lines) + "\n")


def show(prop):
    return sh("systemctl", "show", "-p", prop, "--value", UNIT).strip()


def healthy():
    try:
        with urllib.request.urlopen(API + "/healthz", timeout=1) as reply:
            return reply.status == 200
    except OSError:
        return False


def wait_ready():
    """Both agents open the local API after the firewall, tracing and the restore."""

    def ready():
        if show("ActiveState") == "failed":
            raise RuntimeError("the unit failed: " + journal_tail(20))
        return healthy()

    try:
        wait_until("the local API", ready, timeout=90)
    except RuntimeError as error:
        raise RuntimeError("%s\n%s" % (error, journal_tail(30)))


def start():
    sh("systemctl", "reset-failed", UNIT, check=False)
    sh("systemctl", "start", UNIT)
    wait_ready()


def stop():
    sh("systemctl", "stop", UNIT)


def restart():
    sh("systemctl", "reset-failed", UNIT, check=False)
    sh("systemctl", "restart", UNIT)
    wait_ready()


def main_pid():
    return int(show("MainPID") or 0)


def cursor():
    """A position in the journal: what journal() reads after it belongs to what came next."""
    out = sh("journalctl", "-n", "1", "--show-cursor", "-o", "cat")
    return out.rsplit("-- cursor: ", 1)[-1].strip()


def journal(after=None):
    args = ["journalctl", "-u", UNIT, "-o", "cat", "--no-pager"]
    if after:
        args.append("--after-cursor=" + after)
    sh("journalctl", "--sync", check=False)
    return sh(*args)


def journal_tail(lines):
    return "\n".join(journal().splitlines()[-lines:])


STAMP = re.compile(r"^(\d{4}[-/]\d\d[-/]\d\d[ T]\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:?\d\d)? )?((INFO|WARN|ERROR) )?")


def messages(text):
    """Log lines without their time and level."""
    return [STAMP.sub("", line) for line in text.splitlines()]


# --- the control plane ------------------------------------------------------


class ControlPlane:
    """fakecp and its admin listener."""

    def __init__(self):
        self.proc = subprocess.Popen(
            [LAB + "/bin/fakecp", "--pki-dir", CERTS, "--host-key", "lab-host-key"],
            stdout=subprocess.PIPE,
            stderr=open("/tmp/fakecp.log", "w"),
            text=True,
        )
        line = self.proc.stdout.readline().strip()
        if line != "fakecp ready":
            raise RuntimeError("fakecp did not start: %r" % line)

    def call(self, method, path, body=None):
        request = urllib.request.Request(ADMIN + path, data=body, method=method)
        try:
            with urllib.request.urlopen(request, timeout=10) as reply:
                return json.load(reply)
        except urllib.error.HTTPError as error:
            raise RuntimeError("%s %s: %s" % (method, path, error.read().decode(errors="replace").strip()))

    def counts(self):
        return self.call("GET", "/counts")

    def hellos(self):
        return self.counts()["messages"].get("hello", {}).get("count", 0)

    def push(self, document):
        """Sends one bundle and returns the refusal of the agent, "" when it applied it."""
        body = json.dumps(document).encode()

        def send():
            return self.call("POST", "/push/raw", body)["command_id"]

        sent = wait_until("an agent stream", send, timeout=45, pause=0.3)

        def answered():
            counts = self.counts()
            if sent in counts["acks"]:
                return (counts["ack_errors"].get(sent, ""),)

        return wait_until("the ack of the bundle", answered, timeout=30)[0]

    def apply(self, document):
        refusal = self.push(document)
        if refusal:
            raise RuntimeError("the agent refused the bundle: " + refusal)


# --- the local API ----------------------------------------------------------


def read_token(path=TOKEN_FILE):
    try:
        with open(path) as source:
            return source.read().strip()
    except FileNotFoundError:
        return None


def api(path, method="GET", body=None, token=ANY):
    """(status, decoded body). The full token unless another one, or None, is given."""
    if token is ANY:
        token = read_token()
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(API + path, data=data, method=method)
    if token:
        request.add_header("Authorization", "Bearer " + token)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=10) as reply:
            status, raw = reply.status, reply.read()
    except urllib.error.HTTPError as error:
        status, raw = error.code, error.read()
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, raw.decode(errors="replace")


def get(path):
    status, body = api(path)
    if status != 200:
        raise RuntimeError("GET %s: status %d: %s" % (path, status, body))
    return body


# --- desired state ----------------------------------------------------------


def full_config(rate=None, **global_over):
    """What a new host gets, enforcing."""
    glob = {
        "enabled": True,
        "monitor_only": False,
        "log_allowed": False,
        "log_blocked": True,
        "enable_conntrack": True,
        "enable_synflood": True,
        "enable_ratelimit": True,
        "enable_geoblock": False,
        "max_payload_bytes": 0,
    }
    glob.update(global_over)
    limits = {
        "window_ms": 1000,
        "max_pps": 10000,
        "max_bps": 12500000,
        "max_syn_pps": 1000,
        "burst_pps": 2000,
        "burst_syn": 200,
        "drop_on_limit": True,
        "syn_pressure_pps": 50000,
    }
    limits.update(rate or {})
    return {
        "global": glob,
        "rate": limits,
        "anomaly": {"detect_xmas": True, "detect_null": True, "detect_fin_only": True, "drop_on_detect": True},
        "port_scan": {"enabled": False, "window_ms": 0, "max_unique_ports": 0, "drop_on_detect": False},
    }


def stamp(offset=0.0):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + offset))


def entry(ip, ttl=None):
    out = {"ip": ip, "added_at": stamp()}
    if ttl:
        out["expires_at"] = stamp(ttl)
    return out


def port_rule(port, proto, action, direction="ingress"):
    return {"port": port, "proto": proto, "direction": direction, "action": action}


def state(block=(), allow=(), egress=(), ports=(), ingress="allow", egress_default="allow", config=None, policies=None):
    """A desired state bundle. block, allow and egress are addresses or ready entries."""

    def entries(items):
        return [item if isinstance(item, dict) else entry(item) for item in items]

    enabled = bool(ports) or ingress == "deny" or egress_default == "deny"
    document = {
        "ebpf_state": {
            "config": config or full_config(),
            "blocklist": entries(block),
            "allowlist": entries(allow),
            "geo_blocked": [],
            "geo_mode": "block",
            "port_policies": list(ports),
            "port_policy_config": {"enabled": enabled, "default_ingress": ingress, "default_egress": egress_default},
            "egress_blocklist": entries(egress),
        }
    }
    if policies is not None:
        document["trace_policies"] = policies
    return document
