//! Attaching the XDP entry program: the mode the driver takes, and who holds the hook otherwise.

use aya::{
    Ebpf,
    programs::{Xdp, links::FdLink, loaded_programs, xdp::XdpMode as AyaXdpMode},
};

use super::{XdpMode, replaced};
use crate::{AttachError, errno_of, loader::chain, netlink::Netlink};

pub(super) const ENTRY: &str = "wafio_xdp_firewall";

struct Refused {
    reason: String,
    errno: Option<i32>,
}

/// Attaches in the mode asked for and returns the mode in force. `Auto` takes the generic mode where the driver
/// refuses the program: the kernel does not fall back on its own.
pub(super) fn attach(
    object: &mut Ebpf,
    interface: &str,
    index: u32,
    requested: XdpMode,
) -> Result<(FdLink, XdpMode), AttachError> {
    let failed = |reason, errno| AttachError::Program {
        program: format!("XDP to {interface}"),
        reason,
        errno,
    };
    let program: &mut Xdp = object
        .program_mut(ENTRY)
        .ok_or_else(|| {
            failed(
                format!("XDP program '{ENTRY}' not found in collection"),
                None,
            )
        })?
        .try_into()
        .map_err(|error| failed(chain(&error), None))?;
    let first = match requested {
        XdpMode::Auto => AyaXdpMode::Default,
        XdpMode::Generic => AyaXdpMode::Skb,
        XdpMode::Driver => AyaXdpMode::Driver,
        XdpMode::Offload => AyaXdpMode::Hardware,
    };
    let refused = match attach_in(program, index, first) {
        Ok(link) => return Ok((link, requested)),
        Err(refused) => refused,
    };
    if requested == XdpMode::Auto
        && let Ok(link) = attach_in(program, index, AyaXdpMode::Skb)
    {
        tracing::info!(
            "XDP: {interface} refuses the program in native mode ({}); attached in generic (skb) mode",
            refused.reason
        );
        return Ok((link, XdpMode::Generic));
    }
    Err(match holder(index) {
        Some(holder) => failed(
            format!("held by {holder}: {}", refused.reason),
            refused.errno,
        ),
        // The kernel answers EINVAL when the interface goes away under the attach, which would count as lasting.
        None => {
            let error = failed(refused.reason, refused.errno);
            if replaced(interface, index) {
                AttachError::InterfaceReplaced(Some(error.to_string()))
            } else {
                error
            }
        }
    })
}

fn attach_in(program: &mut Xdp, index: u32, mode: AyaXdpMode) -> Result<FdLink, Refused> {
    let refused = |error: &(dyn std::error::Error + 'static)| Refused {
        reason: chain(error),
        errno: errno_of(error),
    };
    let id = program
        .attach(index, mode)
        .map_err(|error| refused(&error))?;
    let link = program.take_link(id).map_err(|error| refused(&error))?;
    // aya falls back to a netlink attachment, which would go on filtering after the agent is killed.
    FdLink::try_from(link).map_err(|error| Refused {
        reason: format!("the kernel gave no BPF link: {}", chain(&error)),
        errno: None,
    })
}

/// The XDP program on the interface, named for a person. `None` without one.
pub(super) fn holder(index: u32) -> Option<String> {
    let id = Netlink::open(index).ok()?.xdp_program().ok()??;
    let name = loaded_programs()
        .filter_map(Result::ok)
        .find(|program| program.id() == id)
        .and_then(|program| program.name_as_str().map(str::to_owned))
        .filter(|name| !name.is_empty());
    Some(match name {
        Some(name) => format!("program {name} (id {id})"),
        None => format!("another program (id {id})"),
    })
}
