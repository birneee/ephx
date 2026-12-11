//! `netlink`, which the guardian runs for each request of a session's program that the BPF
//! programs reported: it journals what a request changed, by reading its interface's settings
//! back, or logs why it was refused

use super::{Error, Result, Shim, refuse};
use crate::{
    config::Settings,
    history::Event,
    key::{self, Ethtool, Key},
    lsm::Request,
    netdev,
};

/// `netlink done|refused ERRNO REQUEST LATER`: REQUEST is the decoded request as JSON, LATER
/// those reported after it, whose settings their own runs journal; the guardian puts the
/// request's call in `EPHX_INVOKED`
pub fn run(shim: &Shim, args: &[String]) -> Result<i32> {
    let [outcome, error, request, later] = args else {
        return refuse("netlink needs an outcome, an errno, a request and the later ones");
    };
    let request: Request = parsed(request)?;
    match outcome.as_str() {
        "refused" => Err(Error::Refused(refusal(shim, &request))),
        "done" => {
            let later: Vec<Request> = parsed(later)?;
            let error = error.parse::<i32>().ok().filter(|&errno| errno != 0);
            journal(shim, &request, &later, error)?;
            Ok(0)
        }
        outcome => refuse(format!("netlink {outcome} is not an outcome")),
    }
}

fn parsed<T: serde::de::DeserializeOwned>(json: &str) -> Result<T> {
    serde_json::from_str(json).map_err(|e| Error::Failed(e.to_string()))
}

/// Why the BPF programs refused `request`: what the policy doesn't allow, or what changing it
/// would lose that ephx couldn't restore
fn refusal(shim: &Shim, request: &Request) -> String {
    let generic =
        "ephx allows only the link, ethtool and NAPI settings it can roll back".to_owned();
    if request.call.starts_with("NETDEV_CMD_NAPI_SET") {
        let checked = request.dev.as_deref().map(|dev| {
            shim.check_unprotected(dev)
                .and_then(|()| shim.check_netdev(dev, "napi", |settings| settings.napi))
        });
        return match checked {
            Some(Err(Error::Refused(reason))) => reason,
            _ => "ephx allows only the NAPIs the allowed interfaces had when the session started, whose settings it journaled".into(),
        };
    }
    let Some(dev) = &request.dev else {
        return generic;
    };
    if let Err(Error::Refused(reason)) = shim.check_unprotected(dev) {
        return reason;
    }
    let Some(netdev) = shim.rules.netdev(dev) else {
        return format!("the policy's netdev names no rule for {dev}");
    };
    let link = ["RTM_NEWLINK ", "RTM_SETLINK "]
        .iter()
        .any(|call| request.call.starts_with(call));
    let group = request.asked_all.or_else(|| {
        request.asked.iter().find_map(|key| match key {
            Key::Ethtool { group, .. } => Some(*group),
            _ => None,
        })
    });
    let denied = match (link, group) {
        (true, _) => denied_link(&netdev.settings, request),
        (false, Some(group)) => denied_ethtool(&netdev.settings, group, request),
        (false, None) => return generic,
    };
    if let Some(denied) = denied {
        return format!("the policy's netdev rule for {dev} doesn't allow {denied}");
    }
    let mut host = shim.host();
    let lost = match (link, group) {
        (true, _) => netdev::lost_state(&mut host, dev, &request.settings).unwrap_or_default(),
        (_, Some(Ethtool::Fec)) if !key::fec_readable(dev) => {
            return format!("ephx can't read back the FEC encoding of {dev}, so not restore it");
        }
        (_, Some(group)) => {
            let changes = shim.session().map(|session| session.changes);
            netdev::lost_with(&mut host, dev, group, &changes.unwrap_or_default())
        }
        (false, None) => vec![],
    };
    match lost.is_empty() {
        true => generic,
        false => format!(
            "the kernel would drop {} of {dev}, which ephx couldn't restore",
            lost.join(", ")
        ),
    }
}

/// The first setting of a link request `settings` don't allow
fn denied_link(settings: &Settings, request: &Request) -> Option<String> {
    let mut asked = request.settings.iter();
    let (setting, value) = asked.find(|(setting, value)| !settings.allows_link(setting, value))?;
    Some(format!("link {setting} {value}"))
}

/// What of an ethtool request of the kind `group` `settings` don't allow
fn denied_ethtool(settings: &Settings, group: Ethtool, request: &Request) -> Option<String> {
    if group != Ethtool::Rings {
        return (!settings.allows(group)).then(|| group.name().to_owned());
    }
    let mut asked = request.settings.iter();
    let (setting, value) = asked.find(|(setting, value)| !settings.ring(setting).allows(value))?;
    Some(format!("rings {setting} {value}"))
}

/// Journals the settings of the request's interface that it changed: those that differ from
/// what the journal holds of them, read back, but those a `later` request asked for. A
/// request that changed nothing, as the settings already were so, a request after it changed
/// them first, or the kernel refused it with `error`, is logged as such.
fn journal(shim: &Shim, request: &Request, later: &[Request], error: Option<i32>) -> Result<()> {
    let Some(dev) = &request.dev else {
        return Ok(());
    };
    let mut host = shim.host();
    let mut keys = netdev::interface_keys(&mut host, dev)?;
    keys.retain(|key| !later.iter().any(|request| request.asks(key)));
    let changed = shim.journal_read_back(&mut host, keys, &|key| request.asks(key))?;
    if changed > 0 && error.is_none() {
        return Ok(());
    }
    let invoked = shim.invoked.clone();
    shim.log(Event::Change {
        applied: invoked.clone(),
        invoked,
        rollback: match changed {
            0 => "(nothing changed)".into(),
            _ => "(see the changes above)".into(),
        },
        side_effect: false,
        error: error.map(|errno| std::io::Error::from_raw_os_error(errno).to_string()),
    })
}
