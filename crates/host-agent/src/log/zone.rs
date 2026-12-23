//! Local time from a TZif file (RFC 8536).

use std::{fmt, fs::File, io::Read as _, path::Path};

/// Far above the largest zone file.
const MAX_BYTES: u64 = 64 << 10;
const HEADER: usize = 44;

/// The offset from UTC over time. The default is UTC.
// shortcut: the rule after the last listed change is not applied; a zone file built "slim" for a zone with summer time
// then stays on standard time. Debian and Ubuntu list the changes up to 2037.
#[derive(Debug, Default)]
pub(crate) struct Zone {
    /// When each offset starts, in order.
    changes: Vec<(i64, i32)>,
    before: i32,
}

impl Zone {
    /// UTC when there is no file or it is not a zone file, as in Go.
    pub(crate) fn load(path: Option<&Path>) -> Self {
        let read = |path: &Path| {
            let mut data = Vec::new();
            let file = File::open(path).ok()?;
            file.take(MAX_BYTES).read_to_end(&mut data).ok()?;
            Self::parse(&data)
        };
        path.and_then(read).unwrap_or_default()
    }

    fn parse(data: &[u8]) -> Option<Self> {
        let mut header = Header::read(data)?;
        let mut body = data.get(HEADER..)?;
        let mut width = 4;
        if header.version >= b'2' {
            // The 64-bit data follows the 32-bit data.
            body = body.get(header.size(4)?..)?;
            header = Header::read(body)?;
            body = body.get(HEADER..)?;
            width = 8;
        }
        let times = body.get(..header.times.checked_mul(width)?)?;
        let body = body.get(times.len()..)?;
        let indices = body.get(..header.times)?;
        let types = body
            .get(header.times..)?
            .get(..header.types.checked_mul(6)?)?;
        let offset = |index: u8| {
            let entry = types.get(usize::from(index) * 6..)?.first_chunk::<4>()?;
            Some(i32::from_be_bytes(*entry))
        };
        let changes = times
            .chunks_exact(width)
            .zip(indices)
            .map(|(time, &index)| {
                let at = match *time {
                    [a, b, c, d] => i64::from(i32::from_be_bytes([a, b, c, d])),
                    _ => i64::from_be_bytes(time.try_into().ok()?),
                };
                Some((at, offset(index)?))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            changes,
            before: offset(0)?,
        })
    }

    pub(crate) fn local(&self, unix: i64) -> LocalTime {
        let past = self.changes.partition_point(|&(at, _)| at <= unix);
        let offset = past
            .checked_sub(1)
            .map_or(self.before, |last| self.changes[last].1);
        LocalTime::from_seconds(unix.saturating_add(offset.into()))
    }
}

struct Header {
    version: u8,
    /// The counts of the header, in its order.
    ut_flags: usize,
    standard_flags: usize,
    leaps: usize,
    times: usize,
    types: usize,
    names: usize,
}

impl Header {
    fn read(data: &[u8]) -> Option<Self> {
        let header = data.first_chunk::<HEADER>()?;
        if !header.starts_with(b"TZif") {
            return None;
        }
        let count = |index: usize| {
            let bytes = header[20 + index * 4..].first_chunk::<4>()?;
            usize::try_from(u32::from_be_bytes(*bytes)).ok()
        };
        Some(Self {
            version: header[4],
            ut_flags: count(0)?,
            standard_flags: count(1)?,
            leaps: count(2)?,
            times: count(3)?,
            types: count(4)?,
            names: count(5)?,
        })
    }

    /// The length of the data after the header, with times of `width` bytes.
    fn size(&self, width: usize) -> Option<usize> {
        [
            self.times.checked_mul(width + 1)?,
            self.types.checked_mul(6)?,
            self.names,
            self.leaps.checked_mul(width + 4)?,
            self.standard_flags,
            self.ut_flags,
        ]
        .into_iter()
        .try_fold(0, usize::checked_add)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LocalTime {
    pub(crate) year: i64,
    pub(crate) month: u8,
    pub(crate) day: u8,
    pub(crate) hour: u8,
    pub(crate) minute: u8,
    pub(crate) second: u8,
}

impl LocalTime {
    fn from_seconds(seconds: i64) -> Self {
        let (days, of_day) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
        // The civil calendar of a day number, in 400-year eras that start on 1 March.
        let shifted = days + 719_468;
        let era = shifted.div_euclid(146_097);
        let of_era = shifted.rem_euclid(146_097);
        let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
        let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let from_march = (5 * of_year + 2) / 153;
        let month = if from_march < 10 {
            from_march + 3
        } else {
            from_march - 9
        };
        Self {
            year: year_of_era + era * 400 + i64::from(month <= 2),
            month: month as u8,
            day: (of_year - (153 * from_march + 2) / 5 + 1) as u8,
            hour: (of_day / 3600) as u8,
            minute: (of_day / 60 % 60) as u8,
            second: (of_day % 60) as u8,
        }
    }
}

/// As Go's log package writes the time.
impl fmt::Display for LocalTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        } = self;
        write!(
            f,
            "{year:04}/{month:02}/{day:02} {hour:02}:{minute:02}:{second:02}"
        )
    }
}
