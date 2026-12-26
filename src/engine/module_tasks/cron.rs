//! Numeric cron fields are compiled once. The host supplies the UTC offset
//! at dispatch time so the engine never depends on a process-global timezone.
use crate::common::clock::civil_from_days;

const MONTHS: &[&str] = &[
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const WEEKDAYS: &[&str] = &["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

pub(super) struct Cron {
    fields: [u64; 6],
    both_days_restricted: bool,
    seconds: bool,
}

fn number(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn field(s: &str, low: u32, high: u32, names: &[&str]) -> Option<u64> {
    let parse = |n: &str| {
        number(n)
            .or_else(|| {
                names
                    .iter()
                    .position(|v| n.eq_ignore_ascii_case(v))
                    .map(|i| i as u32 + low)
            })
            .filter(|v| (low..=high).contains(v))
    };
    let mut bits = 0;
    for part in s.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => (
                range,
                number(step).filter(|s| (1..=high + 1 - low).contains(s))?,
            ),
            None => (part, 1),
        };
        let (from, to) = if range == "*" {
            (low, high)
        } else if let Some((a, b)) = range.split_once('-') {
            (parse(a)?, parse(b)?)
        } else {
            let n = parse(range)?;
            (n, if range == part { n } else { high })
        };
        if from > to {
            return None;
        }
        for i in (from..=to).step_by(step as usize) {
            bits |= 1u64 << i;
        }
    }
    Some(bits)
}

impl Cron {
    pub(super) fn parse(text: &str) -> Option<Self> {
        if text.len() > 256 {
            return None;
        }
        let parts: Vec<_> = text.split_ascii_whitespace().collect();
        let (second, rest) = match parts.len() {
            5 => ("0", &parts[..]),
            6 => (parts[0], &parts[1..]),
            _ => return None,
        };
        let mut week = field(rest[4], 0, 7, WEEKDAYS)?;
        week |= (week >> 7) & 1;
        Some(Self {
            fields: [
                field(second, 0, 59, &[])?,
                field(rest[0], 0, 59, &[])?,
                field(rest[1], 0, 23, &[])?,
                field(rest[2], 1, 31, &[])?,
                field(rest[3], 1, 12, MONTHS)?,
                week,
            ],
            both_days_restricted: !rest[2].starts_with('*') && !rest[4].starts_with('*'),
            seconds: parts.len() == 6,
        })
    }

    fn day_matches(&self, days: i64) -> bool {
        let (_, month, day) = civil_from_days(days);
        let weekday = (days + 4).rem_euclid(7);
        let dom = self.fields[3] & (1 << day) != 0;
        let dow = self.fields[5] & (1 << weekday) != 0;
        self.fields[4] & (1 << month) != 0
            && if self.both_days_restricted {
                dom || dow
            } else {
                dom && dow
            }
    }

    /// Allow a delayed wake anywhere in the scheduled minute for a five-field job.
    pub(super) fn slot(&self, at: u64, offset: i16) -> Option<u64> {
        let local = at as i64 + i64::from(offset) * 60;
        let tod = local.rem_euclid(86400);
        (self.day_matches(local.div_euclid(86400))
            && self.fields[2] & (1 << (tod / 3600)) != 0
            && self.fields[1] & (1 << (tod / 60 % 60)) != 0
            && (!self.seconds || self.fields[0] & (1 << (tod % 60)) != 0))
            .then_some(if self.seconds { at } else { at / 60 })
    }

    // A clock correction must not schedule alarms for already consumed slots.
    pub(super) fn next_after(&self, at: u64, offset: i16, fired: Option<u64>) -> Option<u64> {
        let floor = fired.map_or(at, |slot| {
            at.max(if self.seconds { slot } else { slot * 60 })
        });
        self.next(floor, offset)
    }

    /// Find the next alarm without polling. Eight years covers the longest
    /// gap between leap days across a non-leap century.
    pub(super) fn next(&self, at: u64, offset: i16) -> Option<u64> {
        let shift = i64::from(offset) * 60;
        let start = at as i64 + shift + 1;
        let first = start.div_euclid(86400);
        for days in first..=first + 8 * 366 {
            if !self.day_matches(days) {
                continue;
            }
            let floor = (start - days * 86400).max(0);
            let mut hours = self.fields[2] & (u64::MAX << (floor / 3600));
            while hours != 0 {
                let h = i64::from(hours.trailing_zeros()) * 3600;
                hours &= hours - 1;
                let mut minutes = self.fields[1] & (u64::MAX << ((floor - h).max(0) / 60));
                while minutes != 0 {
                    let m = h + i64::from(minutes.trailing_zeros()) * 60;
                    minutes &= minutes - 1;
                    let seconds = self.fields[0] & (u64::MAX << (floor - m).max(0));
                    if seconds != 0 {
                        return u64::try_from(
                            days * 86400 + m + i64::from(seconds.trailing_zeros()) - shift,
                        )
                        .ok();
                    }
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calendar_rollover_offsets_steps_and_weekdays() {
        let time = Cron::parse("0 8 * * mon-fri").unwrap();
        assert_eq!(time.slot(23, 480), Some(0));
        assert_eq!(time.slot(61, 480), None);
        assert_eq!(time.next(0, 480), Some(86400));
        assert_eq!(time.next(86400, 480), Some(4 * 86400));
        assert_eq!(
            Cron::parse("0 17 * * sun,7").unwrap().next(0, -60),
            Some(3 * 86400 + 18 * 3600)
        );
        let leap = Cron::parse("5-55/10 0 0 29 feb *").unwrap();
        assert_eq!(leap.next(19_723 * 86400, 0), Some(19_782 * 86400 + 5));
        assert_eq!(leap.next(19_782 * 86400 + 5, 0), Some(19_782 * 86400 + 15));
        assert_eq!(Cron::parse("0 0 31 feb *").unwrap().next(0, 0), None);
        for bad in [
            "",
            "* * * *",
            "*/0 * * * *",
            "5-1 * * * *",
            "* * * * 8",
            "1,,3 * * * *",
            "60 * * * * *",
            "0 0 0 jan *",
            "0 0 1/2 * ?",
        ] {
            assert!(Cron::parse(bad).is_none(), "{bad}");
        }
    }
}
