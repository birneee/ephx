//! The settings of an interface's NAPIs, its queues' polling contexts, by the netdev family of
//! generic netlink: `napi-get` reads them, `napi-set` sets them. A NAPI is named by its id
//! alone; since Linux 6.13 a queue keeps its NAPI's id and settings when the driver recreates
//! its queues.

use std::{fs, io, path::Path, sync::OnceLock};

use super::{Key, quote};
use crate::sys;

const NAPI_GET: u8 = 11;
const NAPI_SET: u8 = 14;
const IFINDEX: u16 = 1;
const ID: u16 = 2;

/// The settings `napi-set` takes, named as the netdev family's spec does: their attribute, their
/// size, and the file of the interface whose value a new NAPI gets, else 0
pub const SETTINGS: [(&str, u16, usize, Option<&str>); 3] = [
    ("defer-hard-irqs", 5, 4, Some("napi_defer_hard_irqs")),
    ("gro-flush-timeout", 6, 8, Some("gro_flush_timeout")),
    ("irq-suspend-timeout", 7, 8, None),
];

/// A NAPI as `napi-get` shows it: its id, its interface's index, and the settings the kernel
/// has
#[derive(Debug, PartialEq)]
pub struct Napi {
    pub id: u32,
    pub ifindex: u32,
    pub settings: Vec<(&'static str, u64)>,
}

impl Napi {
    /// The NAPI of the attributes of an answer to `napi-get`
    fn parse(attributes: &[u8]) -> Option<Napi> {
        let attributes = sys::netlink_attributes(attributes);
        let value_of = |wanted: u16| {
            let mut values = attributes.iter().filter(|(kind, _)| *kind == wanted);
            values.find_map(|(_, value)| number(value))
        };
        let settings = SETTINGS
            .iter()
            .filter_map(|&(name, kind, ..)| Some((name, value_of(kind)?)))
            .collect();
        Some(Napi {
            id: value_of(ID)? as u32,
            ifindex: value_of(IFINDEX)? as u32,
            settings,
        })
    }
}

/// The value of a number attribute, a u32 or, as the netdev family's timeouts may be, a u64
pub fn number(value: &[u8]) -> Option<u64> {
    match value {
        &[a, b, c, d] => Some(u32::from_ne_bytes([a, b, c, d]).into()),
        value => Some(u64::from_ne_bytes(value.try_into().ok()?)),
    }
}

fn family() -> io::Result<u16> {
    static FAMILY: OnceLock<Option<u16>> = OnceLock::new();
    let family = FAMILY.get_or_init(|| sys::generic_netlink_family("netdev").ok().flatten());
    family.ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "no netdev netlink family"))
}

/// The NAPIs of the interface of index `ifindex`, or of all; none where the kernel can't show
/// them
pub fn napis(ifindex: Option<u32>) -> Vec<Napi> {
    let index = ifindex.map(u32::to_ne_bytes);
    let attributes: Vec<(u16, &[u8])> = index.iter().map(|i| (IFINDEX, &i[..])).collect();
    let answers =
        family().and_then(|family| sys::generic_netlink(family, NAPI_GET, true, &attributes));
    let napis = answers.unwrap_or_default().into_iter();
    let napis = napis.filter_map(|answer| Napi::parse(&answer));
    napis
        .filter(|napi| ifindex.is_none_or(|i| napi.ifindex == i))
        .collect()
}

/// The NAPIs of `dev`
pub fn of(dev: &str) -> Vec<Napi> {
    sys::interface_index(dev).map_or_else(Vec::new, |index| napis(Some(index)))
}

/// The keys of the settings of `napis`, of `dev`
pub fn keys(dev: &str, napis: &[Napi]) -> Vec<Key> {
    let keys = napis.iter().flat_map(|napi| {
        napi.settings.iter().map(move |(setting, _)| Key::Napi {
            dev: dev.into(),
            id: napi.id,
            setting: (*setting).into(),
        })
    });
    keys.collect()
}

/// The `setting` of NAPI `id` among `napis`, of `dev`; of a NAPI that is gone, as when its
/// driver was loaded again, what a new one gets: `dev`'s own value, which its NAPIs start with
pub fn value(napis: &[Napi], dev: &str, id: u32, setting: &str) -> io::Result<String> {
    let Some(napi) = napis.iter().find(|napi| napi.id == id) else {
        let file = SETTINGS
            .iter()
            .find_map(|&(name, .., file)| (name == setting).then_some(file));
        let Some(file) = file.flatten() else {
            return Ok("0".into());
        };
        let value = fs::read_to_string(Path::new("/sys/class/net").join(dev).join(file))?;
        return Ok(value.trim().to_owned());
    };
    let value = napi.settings.iter().find(|(name, _)| *name == setting);
    value.map(|(_, value)| value.to_string()).ok_or_else(|| {
        let error = format!("NAPI {id} of {dev} shows no {setting}");
        io::Error::new(io::ErrorKind::NotFound, error)
    })
}

/// Sets `setting` of NAPI `id` to `value`
pub fn write(id: u32, setting: &str, value: &str) -> io::Result<()> {
    let (attribute, value) = encode(setting, value)?;
    let attributes = [(ID, &id.to_ne_bytes()[..]), (attribute, &value)];
    sys::generic_netlink(family()?, NAPI_SET, false, &attributes).map(drop)
}

/// The attribute and value of `napi-set` that set `setting` to `value`
fn encode(setting: &str, value: &str) -> io::Result<(u16, Vec<u8>)> {
    let invalid = |what: String| io::Error::new(io::ErrorKind::InvalidInput, what);
    let &(_, attribute, size, _) = SETTINGS
        .iter()
        .find(|(name, ..)| *name == setting)
        .ok_or_else(|| invalid(format!("no NAPI setting {setting}")))?;
    let value: u64 = value
        .parse()
        .ok()
        .filter(|&value| size == 8 || value <= u32::MAX.into())
        .ok_or_else(|| invalid(format!("{setting} {value} is no number of {size} bytes")))?;
    let bytes = match size {
        4 => (value as u32).to_ne_bytes().to_vec(),
        _ => value.to_ne_bytes().to_vec(),
    };
    Ok((attribute, bytes))
}

/// The command that sets `setting` of NAPI `id` to `value`, as the kernel's ynl takes it
pub fn command(id: u32, setting: &str, value: &str) -> String {
    let json = format!(r#"{{"id": {id}, "{setting}": {value}}}"#);
    format!("ynl --family netdev --do napi-set --json {}", quote(&json))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut bytes = ((4 + value.len()) as u16).to_ne_bytes().to_vec();
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(value);
        bytes
    }

    #[test]
    fn parses_napis() {
        let mut answer = attribute(ID, &33u32.to_ne_bytes());
        answer.extend(attribute(IFINDEX, &2u32.to_ne_bytes()));
        answer.extend(attribute(5, &2u32.to_ne_bytes()));
        answer.extend(attribute(6, &200_000u64.to_ne_bytes()));
        assert_eq!(
            Napi::parse(&answer),
            Some(Napi {
                id: 33,
                ifindex: 2,
                settings: vec![("defer-hard-irqs", 2), ("gro-flush-timeout", 200_000)],
            })
        );
        assert_eq!(Napi::parse(&attribute(ID, &33u32.to_ne_bytes())), None);
    }

    #[test]
    fn encodes_settings_as_the_kernel_takes_them() {
        assert_eq!(
            encode("defer-hard-irqs", "2").unwrap(),
            (5, 2u32.to_ne_bytes().to_vec())
        );
        assert_eq!(
            encode("irq-suspend-timeout", "20000000").unwrap(),
            (7, 20_000_000u64.to_ne_bytes().to_vec())
        );
        assert!(encode("defer-hard-irqs", "4294967296").is_err());
        assert!(encode("threaded", "1").is_err());
        assert_eq!(
            command(33, "gro-flush-timeout", "200000"),
            r#"ynl --family netdev --do napi-set --json '{"id": 33, "gro-flush-timeout": 200000}'"#
        );
    }
}
