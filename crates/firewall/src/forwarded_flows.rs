//! Connections this host forwards go on after a start. Such a connection has no socket here that proves it to the
//! programs, but netfilter's connection table outlives the agent and knows it.

use std::{
    fs::File,
    io::{self, BufReader},
    ops::ControlFlow,
    path::Path,
    time::{Duration, Instant},
};

use wafio_host_bpf::{
    BoxMap, FirewallMaps, Map, MapError,
    abi::{CONN_FIN, CONN_OUTBOUND, CONN_REPLY, CONN_VERIFIED, ConnKey, ConnVal},
};

use crate::{
    Firewall,
    clock::Now,
    flow_policy::{FlowPolicy, NEVER_FRESH, accepted},
    handle::lock,
    keys::{PROTO_TCP, PROTO_UDP},
};

mod conntrack;
mod host_sockets;
mod routes;
#[cfg(test)]
mod tests;

use conntrack::{DumpError, Entry, reverse};

/// With a stream at full speed one try in twenty to hold an entry meets a packet that undoes it.
const HOLD_TRIES: usize = 20;
/// How long a very large table keeps the agent from its control plane; the policy is in force meanwhile. A full table of
/// the default size takes about 15 s with half a CPU.
const TAKEOVER_LIMIT: Duration = Duration::from_secs(30);
/// Exists while the kernel keeps the table.
const CONNTRACK_COUNT: &str = "/proc/sys/net/netfilter/nf_conntrack_count";
const PROC: &str = "/proc";
/// The SYN bit of the TCP flags an entry has seen.
const TCP_SYN: u32 = 0x02;

type Table = dyn Map<ConnKey, ConnVal>;

#[derive(Debug)]
enum Failure {
    /// The firewall was stopped meanwhile: there is nothing to say.
    Down,
    Failed(String),
}

impl From<MapError> for Failure {
    fn from(error: MapError) -> Self {
        Self::Failed(error.to_string())
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Count {
    taken: usize,
    refused: usize,
    /// Forwarded in, and the programs never saw it accepted.
    unseen: usize,
}

impl Firewall {
    /// Lets the TCP connections this host already forwards through the interface go on; a UDP flow recovers with its
    /// next packet. A connection that the policy in force would not let open ends, also one opened between the attach and
    /// the policy; what geo allow mode spares goes on. Call it from a blocking thread after a start, with the saved policy
    /// in the maps and before the control plane connects, and when XDP is back under a running agent. It ends by
    /// `deadline`; what it did not get to meets the policy.
    pub fn take_over_forwarded(&self, deadline: Instant) {
        self.take_over_from(deadline, Path::new(CONNTRACK_COUNT), Path::new(PROC));
    }

    fn take_over_from(&self, deadline: Instant, count_path: &Path, proc_root: &Path) {
        let mut failures = Vec::new();
        let earlier = self.earlier_connections().unwrap_or_else(|failure| {
            failures.push(failure);
            None
        });
        let earlier = earlier.as_deref();
        // In this order, and one that fails does not stop the ones after it.
        let steps = [
            self.drop_refused(earlier),
            self.keep_host_opened(earlier, proc_root),
            self.copy_forwarded(earlier, deadline, count_path),
            self.pin_connections(),
        ];
        failures.extend(steps.into_iter().filter_map(Result::err));
        report(&failures);
    }

    fn earlier_connections(&self) -> Result<Option<BoxMap<ConnKey, ConnVal>>, Failure> {
        match lock(&self.inner.program).as_ref() {
            Some(program) => Ok(program.take_earlier_connections()?),
            None => Ok(None),
        }
    }

    /// Ends what the policy would not have let the programs track. An inbound entry without a SYN was open before and
    /// has a socket here; an outbound one comes back when it has. Only a connection that the earlier table does not know
    /// is forgotten: who opened the others stays known.
    fn drop_refused(&self, earlier: Option<&Table>) -> Result<(), Failure> {
        self.with_up(|up| {
            let now = Now::read().ktime;
            let maps = &mut up.dataplane.maps;
            let policy = FlowPolicy::read(maps, now, up.taken_over).map_err(Failure::Failed)?;
            let mut errors = Vec::new();
            for inbound in [false, true] {
                drop_refused_in(maps, inbound, &policy, now, earlier, &mut errors);
            }
            joined(errors)
        })
        .unwrap_or(Err(Failure::Down))
    }

    /// Marks the connections of this host's sockets that the host opened itself, as the earlier table has them. TC lets
    /// the next packet of one through if the egress policy does, and only that makes the entry fresh.
    fn keep_host_opened(&self, earlier: Option<&Table>, proc_root: &Path) -> Result<(), Failure> {
        let Some(earlier) = earlier else {
            return Ok(());
        };
        self.with_up(|up| {
            let now = Now::read().ktime;
            let conntrack = up.dataplane.maps.conntrack.as_mut();
            let mut errors = Vec::new();
            for name in ["tcp", "tcp6"] {
                let file = match File::open(proc_root.join("thread-self/net").join(name)) {
                    // No IPv6.
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    opened => opened,
                };
                let read = file.and_then(|file| {
                    host_sockets::parse(BufReader::new(file), &mut |key| {
                        let opened = has_opened(Some(earlier), &key)
                            && matches!(conntrack.insert_new(&key, &opened_value(now)), Ok(true));
                        if opened {
                            // TC may have seen a packet before this entry.
                            let _ = conntrack.remove(&reverse(&key));
                        }
                    })
                });
                if let Err(error) = read {
                    errors.push(format!("read the connections of this host: {error}"));
                }
            }
            joined(errors)
        })
        .unwrap_or(Err(Failure::Down))
    }

    /// Takes over the connections of the kernel's table.
    fn copy_forwarded(
        &self,
        earlier: Option<&Table>,
        deadline: Instant,
        count_path: &Path,
    ) -> Result<(), Failure> {
        // Asking a kernel without the table would load it.
        if count_path.metadata().is_err() {
            return Ok(());
        }
        let start = Instant::now();
        let until = deadline.min(start + TAKEOVER_LIMIT);
        let index = self.with_up(|up| up.attached.as_ref().map(|at| at.interface_index));
        let index = index.flatten().ok_or(Failure::Down)?;
        let failed = |error: io::Error| Failure::Failed(error.to_string());
        let mut netlink = routes::Netlink::connect().map_err(failed)?;
        let over = netlink.over(index).map_err(failed)?;
        let mut count = Count::default();
        let mut stopped = None;
        let read = conntrack::dump(until, &mut |message| {
            let Some(flow) = conntrack::parse(message) else {
                return ControlFlow::Continue(());
            };
            for entry in flow.entries(&over, &mut |to| netlink.route(to)) {
                if let Err(failure) = self.take_over(entry, flow.closing, earlier, &mut count) {
                    stopped = Some(failure);
                    return ControlFlow::Break(());
                }
            }
            ControlFlow::Continue(())
        });
        if count != Count::default() {
            let Count {
                taken,
                refused,
                unseen,
            } = count;
            let took = Duration::from_millis(start.elapsed().as_millis() as u64);
            tracing::info!(
                "took over {taken} forwarded connections in {took:?}, {refused} refused by the policy, {unseen} the \
                 firewall did not see open"
            );
        }
        match (stopped, read) {
            (Some(failure), _) => Err(failure),
            (None, Ok(())) => Ok(()),
            (None, Err(DumpError::TimedOut)) => {
                let limit = until.saturating_duration_since(start);
                Err(Failure::Failed(format!(
                    "the kernel's connection table took longer than {limit:?}"
                )))
            }
            (None, Err(DumpError::Read(error))) => Err(Failure::Failed(format!(
                "read the kernel's connection table: {error}"
            ))),
        }
    }

    /// Judges and writes one entry while the policy stays as it is.
    fn take_over(
        &self,
        entry: Entry,
        closing: bool,
        earlier: Option<&Table>,
        count: &mut Count,
    ) -> Result<(), Failure> {
        self.with_up(|up| {
            let now = Now::read().ktime;
            let maps = &mut up.dataplane.maps;
            let policy = FlowPolicy::read(maps, now, up.taken_over).map_err(Failure::Failed)?;
            judge(maps, &policy, now, entry, closing, earlier, count);
            Ok(())
        })
        .unwrap_or(Err(Failure::Down))
    }

    /// Leaves the table of this agent for the next start.
    fn pin_connections(&self) -> Result<(), Failure> {
        self.with_up(|up| {
            up.taken_over = true;
            match lock(&self.inner.program).as_ref() {
                Some(program) => program.pin_connections().map_err(|error| {
                    Failure::Failed(format!("keep the connections for the next start: {error}"))
                }),
                None => Ok(()),
            }
        })
        .unwrap_or(Err(Failure::Down))
    }
}

fn report(failures: &[Failure]) {
    let messages: Option<Vec<&str>> = failures
        .iter()
        .map(|failure| match failure {
            Failure::Down => None,
            Failure::Failed(message) => Some(message.as_str()),
        })
        .collect();
    if let Some(messages) = messages.filter(|messages| !messages.is_empty()) {
        tracing::warn!(
            "WARN: take over forwarded connections: {}; some may have to reconnect",
            messages.join("\n")
        );
    }
}

fn joined(errors: Vec<String>) -> Result<(), Failure> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(Failure::Failed(errors.join("\n")))
    }
}

/// The entry of a connection that the policy refuses: the client stays out, and the answers meet the egress policy
/// without TC taking them for a connection of the host. Geo allow mode does not spare one that starts now.
fn refused_value(now: u64) -> ConnVal {
    ConnVal {
        first_seen_ns: now,
        last_seen_ns: NEVER_FRESH,
        tcp_state: 1,
        ..ConnVal::default()
    }
}

/// The entry of a connection that the host opened, before its next packet.
fn opened_value(now: u64) -> ConnVal {
    ConnVal {
        flags_seen: CONN_OUTBOUND,
        ..refused_value(now)
    }
}

fn look(table: &Table, key: &ConnKey) -> Option<ConnVal> {
    table.get(key).ok().flatten()
}

fn has_opened(table: Option<&Table>, key: &ConnKey) -> bool {
    let value = table.and_then(|table| look(table, key));
    value.is_some_and(|value| value.flags_seen & CONN_OUTBOUND != 0)
}

/// Gives the connection of a client the entry `value`, unless the one of the programs says as much, and removes the
/// outbound entry that TC makes of answers it sees first. `true` when this wrote the entry.
///
/// The programs run meanwhile. While the outbound entry exists, XDP lets the client in and marks the other as an entry of
/// replies, and then TC makes the outbound one again. So only a look that finds both as they should be ends this. A try
/// ends with the client out, the last one too.
fn hold_inbound(table: &mut Table, key: &ConnKey, value: &ConnVal) -> bool {
    let answers = reverse(key);
    let mut written = false;
    for _ in 0..HOLD_TRIES {
        let right = look(table, key).is_some_and(|present| {
            if value.last_seen_ns == NEVER_FRESH {
                // XDP changes both with every packet it lets in.
                present.last_seen_ns == NEVER_FRESH && present.flags_seen & CONN_REPLY == 0
            } else {
                accepted(&present)
            }
        });
        if !right && table.insert(key, value).is_ok() {
            written = true;
        }
        if matches!(table.remove(&answers), Ok(false)) && right {
            break;
        }
    }
    written
}

/// Writes `entry` if the policy admits it, and counts the result. The entry of a client's connection lets the answers
/// past the egress policy, and the kernel's table does not tell where the client's packets came in. So only a connection
/// that the programs accepted gets one, before the restart or since, with its age and state; the packets of any other meet
/// the policy in both directions. No entry is overwritten but to refuse it.
fn judge(
    maps: &mut FirewallMaps,
    policy: &FlowPolicy,
    now: u64,
    entry: Entry,
    closing: bool,
    earlier: Option<&Table>,
    count: &mut Count,
) {
    let Entry { key, mark } = entry;
    let outbound = mark & CONN_OUTBOUND != 0;
    let present = look(maps.conntrack.as_ref(), &key);
    if !policy.admits(maps, &key, outbound) {
        match present {
            Some(present) if policy.spares(maps, &key, &present) => {
                hold_inbound(maps.conntrack.as_mut(), &key, &present);
            }
            _ => {
                count.refused += 1;
                if !outbound {
                    hold_inbound(maps.conntrack.as_mut(), &key, &refused_value(now));
                }
            }
        }
        return;
    }
    let mut value = ConnVal {
        first_seen_ns: now,
        last_seen_ns: now,
        tcp_state: 1,
        flags_seen: mark,
        ..ConnVal::default()
    };
    if !outbound {
        let seen = present
            .filter(accepted)
            .or_else(|| earlier.and_then(|table| look(table, &key)).filter(accepted));
        let Some(seen) = seen else {
            count.unseen += 1;
            return;
        };
        (value.last_seen_ns, value.tcp_state) = (seen.last_seen_ns, seen.tcp_state);
    }
    if closing {
        value.tcp_state = value.tcp_state.max(CONN_FIN); // a reset one stays so
    }
    let taken = if outbound {
        matches!(maps.conntrack.insert_new(&key, &value), Ok(true))
    } else {
        hold_inbound(maps.conntrack.as_mut(), &key, &value)
    };
    count.taken += usize::from(taken);
}

fn flow_table(maps: &FirewallMaps, inbound: bool) -> Option<&Table> {
    if inbound {
        maps.conntrack_in.as_deref()
    } else {
        Some(maps.conntrack.as_ref())
    }
}

/// An entry that a client or this host opened and that no reply marks, which the policy would not have let open.
fn refuses(maps: &FirewallMaps, policy: &FlowPolicy, key: &ConnKey, value: &ConnVal) -> bool {
    let outbound = value.flags_seen & CONN_OUTBOUND != 0;
    let opened = key.proto == PROTO_UDP
        || key.proto == PROTO_TCP && value.flags_seen & (TCP_SYN | CONN_OUTBOUND) != 0;
    opened
        && value.flags_seen & CONN_REPLY == 0
        && !policy.admits(maps, key, outbound)
        && !policy.spares(maps, key, value)
}

fn drop_refused_in(
    maps: &mut FirewallMaps,
    inbound: bool,
    policy: &FlowPolicy,
    now: u64,
    earlier: Option<&Table>,
    errors: &mut Vec<String>,
) {
    let mut refused = Vec::new();
    let Some(table) = flow_table(maps, inbound) else {
        return;
    };
    let walked = table.for_each(&mut |key, value| {
        if refuses(maps, policy, key, value) {
            refused.push((*key, value.flags_seen));
        }
    });
    errors.extend(walked.err().map(|error| error.to_string()));
    for (key, mark) in refused {
        // Only this mark says that a client opened it. An entry kept for a UDP flow of the host would make its next
        // packet an answer.
        if mark & CONN_VERIFIED != 0 {
            hold_inbound(maps.conntrack.as_mut(), &key, &refused_value(now));
            continue;
        }
        let table = if inbound {
            maps.conntrack_in.as_deref_mut()
        } else {
            Some(maps.conntrack.as_mut() as &mut Table)
        };
        let Some(table) = table else {
            return;
        };
        let done = if key.proto == PROTO_TCP && has_opened(earlier, &key) {
            // Only an entry that is still there.
            match table.get(&key) {
                Ok(Some(_)) => table.insert(&key, &opened_value(now)),
                other => other.map(drop),
            }
        } else {
            table.remove(&key).map(drop)
        };
        errors.extend(done.err().map(|error| error.to_string()));
    }
}
