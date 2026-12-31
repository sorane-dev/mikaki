//! Bounded ICAO Doc 9303 Part 10 DG11 parser and DG1 cross-checker.
//!
//! Only `0x5F0E` (full name) and `0x5F2B` (full date of birth) are projected.
//! Sensitive optional elements such as `0x5F10` (personal number), `0x5F42`
//! (permanent address), and `0x5F12` (telephone) are structurally validated
//! and immediately discarded.
use zeroize::{Zeroize, Zeroizing};

pub(super) const MAX_DG11: usize = 4096;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Dg11Claims {
    pub full_name: Option<String>,
    pub birth_date: Option<String>,
}

impl Drop for Dg11Claims {
    fn drop(&mut self) {
        if let Some(name) = &mut self.full_name {
            name.zeroize();
        }
        if let Some(date) = &mut self.birth_date {
            date.zeroize();
        }
    }
}

fn is_data_element_tag(tag: u16) -> bool {
    matches!(
        tag,
        0x5f0e
            | 0x5f0f
            | 0x5f10
            | 0x5f11
            | 0x5f12
            | 0x5f13
            | 0x5f14
            | 0x5f15
            | 0x5f16
            | 0x5f17
            | 0x5f18
            | 0x5f2b
            | 0x5f42
            | 0x00a0
    )
}

fn read_tag(bytes: &[u8], pos: &mut usize) -> Result<u16, ()> {
    let first = *bytes.get(*pos).ok_or(())?;
    *pos += 1;
    if first == 0x5f {
        let second = *bytes.get(*pos).ok_or(())?;
        *pos += 1;
        if !(0x01..=0x7f).contains(&second) {
            return Err(());
        }
        Ok(u16::from_be_bytes([first, second]))
    } else if matches!(first, 0x5c | 0xa0) {
        Ok(u16::from(first))
    } else {
        Err(())
    }
}

fn read_length(bytes: &[u8], pos: &mut usize) -> Result<usize, ()> {
    let first = *bytes.get(*pos).ok_or(())?;
    *pos += 1;
    match first {
        0..=0x7f => Ok(first as usize),
        0x81 => {
            let n = *bytes.get(*pos).ok_or(())? as usize;
            *pos += 1;
            if n < 128 {
                return Err(());
            }
            Ok(n)
        }
        0x82 => {
            let end = pos.checked_add(2).ok_or(())?;
            let len_bytes = bytes.get(*pos..end).ok_or(())?;
            *pos = end;
            let n = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
            if !(256..=MAX_DG11).contains(&n) {
                return Err(());
            }
            Ok(n)
        }
        _ => Err(()),
    }
}

fn parse_tag_list(value: &[u8]) -> Result<Vec<u16>, ()> {
    if value.is_empty() {
        return Err(());
    }
    let mut pos = 0;
    let mut tags = Vec::new();
    while pos < value.len() {
        let tag = read_tag(value, &mut pos)?;
        if !is_data_element_tag(tag) || tags.contains(&tag) {
            return Err(());
        }
        tags.push(tag);
    }
    Ok(tags)
}

fn normalize_name(value: &[u8]) -> Result<String, ()> {
    if value.is_empty() || value.len() > 256 {
        return Err(());
    }
    let raw = Zeroizing::new(std::str::from_utf8(value).map_err(|_| ())?.to_owned());
    if raw.chars().any(char::is_control) {
        return Err(());
    }
    let normalized = raw
        .split(|c: char| c == '<' || c.is_ascii_whitespace())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if normalized.is_empty() {
        return Err(());
    }
    Ok(normalized)
}

fn parse_full_birth_date(value: &[u8], dg1_birth_mrz: &str) -> Result<String, ()> {
    if value.len() != 8 || !value.iter().all(u8::is_ascii_digit) {
        return Err(());
    }
    let text = std::str::from_utf8(value).map_err(|_| ())?;
    let year: u16 = text[0..4].parse().map_err(|_| ())?;
    let month: u8 = text[4..6].parse().map_err(|_| ())?;
    let day: u8 = text[6..8].parse().map_err(|_| ())?;
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(()),
    };
    if year < 1873 || !(1..=max_day).contains(&day) {
        return Err(());
    }
    // Cross-check the trailing YYMMDD against the signed DG1 MRZ birth date.
    if &value[2..8] != dg1_birth_mrz.as_bytes() {
        return Err(());
    }
    Ok(format!("{year:04}-{month:02}-{day:02}"))
}

pub(super) fn parse(dg11: &[u8], dg1: &super::Dg1Claims) -> Result<Dg11Claims, ()> {
    if dg11.is_empty() || dg11.len() > MAX_DG11 {
        return Err(());
    }
    let mut outer_pos = 0;
    let body = super::encoding::value(dg11, &mut outer_pos, &[0x6b])?;
    if outer_pos != dg11.len() || body.is_empty() {
        return Err(());
    }

    let mut pos = 0;
    let mut expected_tags: Option<Vec<u16>> = None;
    let mut observed_tags = Vec::new();
    let mut first = true;
    let mut out = Dg11Claims::default();

    while pos < body.len() {
        let tag = read_tag(body, &mut pos)?;
        let len = read_length(body, &mut pos)?;
        let end = pos.checked_add(len).ok_or(())?;
        let value = body.get(pos..end).ok_or(())?;
        pos = end;

        if tag == 0x5c {
            if !first {
                return Err(());
            }
            expected_tags = Some(parse_tag_list(value)?);
            first = false;
            continue;
        }
        first = false;

        if !is_data_element_tag(tag) || observed_tags.contains(&tag) {
            return Err(());
        }
        observed_tags.push(tag);

        match tag {
            0x5f0e => out.full_name = Some(normalize_name(value)?),
            0x5f2b => out.birth_date = Some(parse_full_birth_date(value, &dg1.birth_date_mrz)?),
            // Structurally accepted ICAO Doc 9303 Part 10 tags; intentionally not projected.
            _ => {}
        }
    }

    if let Some(expected) = expected_tags
        && observed_tags != expected
    {
        return Err(());
    }

    Ok(out)
}
