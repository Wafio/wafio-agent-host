"""Packets against each firewall rule, with the agent up and a control plane pushing the rules."""

import time

import kernel
import net
from harness import ANY, HOST_IF, api, entry, full_config, port_rule, state

HOST, HOST6, PEER, PEER6 = net.HOST, net.HOST6, net.PEER, net.PEER6


def run(lab, agent):
    peer, cp = lab.peer, lab.cp

    def see(name, value, want=ANY, known=None):
        lab.see(agent, "fw." + name, value, want, known)

    def probes(table):
        """table: name -> (call of the far end, expected result); all run at once."""
        for (name, (_, want)), got in zip(table.items(), peer("many", [call for call, _ in table.values()])):
            see(name, got, want)

    def out(src_port, dst=PEER[2]):
        return net.tcp(None, dst, src_port)

    def inbound(last, port=8080):
        return ["tcp", PEER[last], HOST, port]

    def udp(last, port=5353):
        return ["udp", PEER[last], HOST, port]

    cp.apply(state())
    probes({
        "open.tcp": (inbound(2), True),
        "open.tcp6": (["tcp", PEER6[2], HOST6, 8080], True),
        "open.udp": (udp(2), 1),
        "open.ping": (["ping", PEER[2], HOST], True),
    })
    see("open.out", out(8081), True)
    see("attach", kernel.attachments(HOST_IF))

    # Block and allow lists, one entry with an expiry.
    cp.apply(state(block=[PEER[3], entry(PEER[5], ttl=5), PEER6[3], PEER[4]], allow=[PEER[4]]))
    probes({
        "block.listed": (inbound(3), False),
        "block.other": (inbound(2), True),
        "block.listed6": (["tcp", PEER6[3], HOST6, 8080], False),
        "block.other6": (["tcp", PEER6[2], HOST6, 8080], True),
        "block.allowlisted": (inbound(4), True),
        "block.with_ttl": (inbound(5), False),
    })
    time.sleep(6)
    probes({"block.ttl_expired": (inbound(5), True)})
    status, _ = api("/api/ebpf/blocklist", "POST", {"origin": "jail", "entries": [{"ip": PEER[6], "ttl_ms": 3000}]})
    see("jail.status", status, 200)
    probes({"jail.blocked": (inbound(6), False)})
    time.sleep(4)
    probes({"jail.expired": (inbound(6), True)})

    ssh_and_web = [port_rule(22, "tcp", "allow"), port_rule(8080, "tcp", "allow")]
    cp.apply(state(ports=ssh_and_web, ingress="deny", allow=[PEER[4]]))
    probes({
        "indeny.allowed_port": (inbound(2), True),
        "indeny.other_port": (inbound(2, 9999), False),
        "indeny.udp": (udp(2), 0),
        "indeny.allowlisted_source": (inbound(4, 9999), True),
        "indeny.ping": (["ping", PEER[2], HOST], ANY),
        "indeny.allowed_port6": (["tcp", PEER6[2], HOST6, 8080], True),
        "indeny.other_port6": (["tcp", PEER6[2], HOST6, 9999], False),
    })
    see("indeny.reply_to_host", out(8081), True)
    see("indeny.udp_reply_to_host", net.udp(None, PEER[2], 5354), 1)

    cp.apply(state(ports=[port_rule(9999, "tcp", "drop"), port_rule(5353, "udp", "drop"),
                          port_rule(8082, "tcp", "drop", "egress")]))
    probes({
        "ports.other": (inbound(2), True),
        "ports.tcp_dropped": (inbound(2, 9999), False),
        "ports.udp_dropped": (udp(2), 0),
    })
    see("ports.out", out(8081), True)
    see("ports.out_dropped", out(8082), False)

    cp.apply(state(ports=[port_rule(8081, "tcp", "allow", "egress")], egress_default="deny"))
    see("outdeny.allowed_port", out(8081), True)
    see("outdeny.other_port", out(8082), False)
    see("outdeny.udp", net.udp(None, PEER[2], 5354), 0)
    probes({"outdeny.inbound_reply": (inbound(2), True), "outdeny.ping_in": (["ping", PEER[2], HOST], ANY)})

    cp.apply(state(egress=[PEER[7]]))
    see("egress.listed", out(8081, PEER[7]), False)
    see("egress.other", out(8081), True)
    probes({"egress.inbound_from_listed": (inbound(7), ANY)})

    cp.apply(state(config=full_config(rate={"max_pps": 50, "burst_pps": 10})))
    time.sleep(1.1)
    replies = peer("udp", PEER[2], HOST, 5353, 400)
    see("rate.limited", 0 < replies < 200, True)
    probes({"rate.other_source": (udp(3), 1)})

    syn_pressure(lab, see)

    # The rules the lifecycle scenarios look for again, and what the kernel holds for them.
    cp.apply(state(block=[PEER[3]], ports=ssh_and_web, ingress="deny", egress=[PEER[7]]))
    see("maps.contents", kernel.contents())
    see("maps.shapes", kernel.shapes())


def syn_pressure(lab, see):
    """A flood of made-up sources: a new client is shed while pressure is on, an open connection keeps running."""
    peer, cp = lab.peer, lab.cp
    open_rate = {"max_pps": 1000000, "burst_pps": 100000, "max_bps": 4000000000, "max_syn_pps": 100000,
                 "burst_syn": 100000}
    for label, threshold, passes in (("on", 200, False), ("off", 0, True)):
        cp.apply(state(config=full_config(rate=dict(open_rate, syn_pressure_pps=threshold))))
        time.sleep(1.1)
        peer("hold", PEER[2], HOST, 8080)
        peer("flood_start", HOST, 8080, 3000)
        time.sleep(0.6)
        see("syn.%s.new_client_passes" % label, peer("tcp", PEER[6], HOST, 8080), passes)
        see("syn.%s.open_connection_runs" % label, peer("echo_held"), True)
        see("syn.%s.flood_was_sent" % label, peer("flood_stop") > 500, True)
        time.sleep(1.5)
        see("syn.%s.after_flood" % label, peer("tcp", PEER[6], HOST, 8080), True)
