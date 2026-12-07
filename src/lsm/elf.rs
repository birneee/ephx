//! The programs in a BPF object as clang writes it, with the maps their instructions refer to

use std::io;

/// A program: its section, like `lsm/capable`, its instructions, and the instructions that
/// load a map, by byte offset, with the map's name
pub struct Program {
    pub section: String,
    pub instructions: Vec<u8>,
    pub maps: Vec<(usize, String)>,
}

const SHT_PROGBITS: u32 = 1;
const SHT_REL: u32 = 9;
const SHF_EXECINSTR: u64 = 4;
const R_BPF_64_64: u32 = 1;

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("BPF object: {what}"))
}

struct Section<'a> {
    name: String,
    kind: u32,
    flags: u64,
    data: &'a [u8],
    link: usize,
    info: usize,
}

fn read<const N: usize>(bytes: &[u8], offset: usize) -> io::Result<[u8; N]> {
    super::bytes_at(bytes, offset).ok_or_else(|| invalid("truncated"))
}

fn u16_at(bytes: &[u8], offset: usize) -> io::Result<usize> {
    Ok(u16::from_le_bytes(read(bytes, offset)?) as usize)
}

fn u32_at(bytes: &[u8], offset: usize) -> io::Result<u32> {
    Ok(u32::from_le_bytes(read(bytes, offset)?))
}

fn u64_at(bytes: &[u8], offset: usize) -> io::Result<u64> {
    Ok(u64::from_le_bytes(read(bytes, offset)?))
}

/// The NUL-terminated string at `offset` of a string table
fn string(table: &[u8], offset: usize) -> io::Result<String> {
    let rest = table.get(offset..).ok_or_else(|| invalid("bad string"))?;
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    Ok(String::from_utf8_lossy(&rest[..end]).into_owned())
}

fn sections(object: &[u8]) -> io::Result<Vec<Section<'_>>> {
    if object.get(..4) != Some(b"\x7fELF") || object.get(4) != Some(&2) {
        return Err(invalid("not a 64-bit ELF file"));
    }
    let (offset, size, count) = (
        u64_at(object, 0x28)? as usize,
        u16_at(object, 0x3a)?,
        u16_at(object, 0x3c)?,
    );
    let names = u16_at(object, 0x3e)?;
    let header = |index: usize| offset + index * size;
    let data = |index: usize| -> io::Result<&[u8]> {
        let start = u64_at(object, header(index) + 24)? as usize;
        let len = u64_at(object, header(index) + 32)? as usize;
        object
            .get(start..start + len)
            .ok_or_else(|| invalid("section out of bounds"))
    };
    let name_table = data(names)?;
    (0..count)
        .map(|index| {
            let kind = u32_at(object, header(index) + 4)?;
            Ok(Section {
                name: string(name_table, u32_at(object, header(index))? as usize)?,
                kind,
                flags: u64_at(object, header(index) + 8)?,
                // a section without contents, like NOBITS, has none in the file
                data: if kind == 8 { &[] } else { data(index)? },
                link: u32_at(object, header(index) + 40)? as usize,
                info: u32_at(object, header(index) + 44)? as usize,
            })
        })
        .collect()
}

/// The programs of `object`, every executable section with a name like `lsm/capable`
pub fn programs(object: &[u8]) -> io::Result<Vec<Program>> {
    let sections = sections(object)?;
    let mut programs: Vec<(usize, Program)> = sections
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            s.kind == SHT_PROGBITS && s.flags & SHF_EXECINSTR != 0 && s.name.contains('/')
        })
        .map(|(index, s)| {
            let program = Program {
                section: s.name.clone(),
                instructions: s.data.to_vec(),
                maps: vec![],
            };
            (index, program)
        })
        .collect();
    for relocations in sections.iter().filter(|s| s.kind == SHT_REL) {
        let Some((_, program)) = programs
            .iter_mut()
            .find(|(index, _)| *index == relocations.info)
        else {
            continue;
        };
        let symbols = sections
            .get(relocations.link)
            .ok_or_else(|| invalid("no symbol table"))?;
        let strings = sections
            .get(symbols.link)
            .ok_or_else(|| invalid("no string table"))?;
        for relocation in relocations.data.chunks(16) {
            let offset = u64_at(relocation, 0)? as usize;
            let info = u64_at(relocation, 8)?;
            if info as u32 != R_BPF_64_64 {
                return Err(invalid(&format!(
                    "relocation of type {} in {}",
                    info as u32, program.section
                )));
            }
            let symbol = (info >> 32) as usize * 24;
            let name = string(strings.data, u32_at(symbols.data, symbol)? as usize)?;
            program.maps.push((offset, name));
        }
    }
    Ok(programs.into_iter().map(|(_, program)| program).collect())
}
