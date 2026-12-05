//! Pure-Rust zero-dependency UTC cron & interval schedule parser for `[[cron]]`.
//!
//! Supports:
//! - Standard 5-field UTC cron expressions: `min hour dom mon dow`
//!   with `*`, `*/step`, `a-b`, `a-b/step`, comma-separated lists, `0`/`7` for Sunday,
//!   and optional 3-letter month/weekday names (`JAN`..`DEC`, `SUN`..`SAT`).
//! - Shorthands: `@yearly`, `@annually`, `@monthly`, `@weekly`, `@daily`, `@midnight`, `@hourly`.
//! - Fixed-interval shorthands: `@every <n>(ms|s|m|h|d)` (e.g. `@every 30s`, `@every 5m`).

use serde::{Deserialize, Serialize};

/// Parsed schedule for a `[[cron]]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CronSchedule {
    /// Fixed interval in milliseconds (`@every ...`).
    IntervalMs(u64),
    /// Standard 5-field UTC cron expression.
    Cron {
        /// Bitmask for minutes 0..=59.
        minutes: u64,
        /// Bitmask for hours 0..=23.
        hours: u32,
        /// Bitmask for days of month 1..=31 (bit `d` set for day `d`).
        dom: u32,
        /// True when `dom` was explicitly restricted (not `*`).
        dom_restricted: bool,
        /// Bitmask for months 1..=12 (bit `m` set for month `m`).
        months: u16,
        /// Bitmask for days of week 0..=6 (0 = Sunday).
        dow: u8,
        /// True when `dow` was explicitly restricted (not `*`).
        dow_restricted: bool,
    },
}

impl CronSchedule {
    /// Parses a cron expression or `@every <dur>` / `@hourly` / `@daily` shorthand.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("cron schedule cannot be empty".to_string());
        }
        if let Some(rest) = s.strip_prefix("@every") {
            let dur_str = rest.trim();
            if dur_str.is_empty() {
                return Err("`@every` requires a duration (e.g. `@every 30s`, `@every 5m`)".into());
            }
            let ms = parse_duration_ms(dur_str)?;
            if ms == 0 {
                return Err("`@every` duration must be greater than 0".into());
            }
            return Ok(Self::IntervalMs(ms));
        }

        let expanded = match s.to_ascii_lowercase().as_str() {
            "@yearly" | "@annually" => "0 0 1 1 *",
            "@monthly" => "0 0 1 * *",
            "@weekly" => "0 0 * * 0",
            "@daily" | "@midnight" => "0 0 * * *",
            "@hourly" => "0 * * * *",
            _ => s,
        };

        let fields: Vec<&str> = expanded.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(format!(
                "invalid cron schedule `{raw}`: expected 5 fields (`min hour dom mon dow`) or shorthand (`@hourly`, `@daily`, `@every 5m`)"
            ));
        }

        let minutes = parse_field_u64(fields[0], 0, 59, None)?;
        let hours = parse_field_u64(fields[1], 0, 23, None)? as u32;
        let dom_restricted = !is_unrestricted(fields[2]);
        let dom = parse_field_u64(fields[2], 1, 31, None)? as u32;
        let months = parse_field_u64(fields[3], 1, 12, Some(parse_month_name))? as u16;
        let dow_restricted = !is_unrestricted(fields[4]);
        let raw_dow = parse_field_u64(fields[4], 0, 7, Some(parse_dow_name))?;
        // Normalize 7 (Sunday) into bit 0.
        let dow = ((raw_dow & 0x7F) | ((raw_dow >> 7) & 1)) as u8;

        if minutes == 0 || hours == 0 || dom == 0 || months == 0 || dow == 0 {
            return Err(format!("cron schedule `{raw}` matches no timestamps"));
        }

        Ok(Self::Cron {
            minutes,
            hours,
            dom,
            dom_restricted,
            months,
            dow,
            dow_restricted,
        })
    }

    /// Computes the next UTC fire timestamp in milliseconds strictly after `after_ms`.
    pub fn next_after(&self, after_ms: u64) -> Option<u64> {
        match *self {
            Self::IntervalMs(interval) => {
                let step = interval.max(1);
                // Align to next interval boundary strictly after `after_ms` when `after_ms > 0`,
                // or `after_ms + step`. Using `after_ms.saturating_add(step)` guarantees exact
                // `step` spacing from the previous fire/anchor without drift on arbitrary start clocks.
                after_ms.checked_add(step)
            }
            Self::Cron {
                minutes,
                hours,
                dom,
                dom_restricted,
                months,
                dow,
                dow_restricted,
            } => {
                // Start at the next whole minute strictly after `after_ms`.
                let mut total_min = (after_ms / 60_000).checked_add(1)?;
                let (mut year, mut month, mut day, mut hour, mut minute) =
                    civil_from_epoch_minutes(total_min);
                let max_year = year.saturating_add(100);

                while year <= max_year {
                    // 1. Advance month if needed.
                    if (months & (1u16 << month)) == 0 {
                        if let Some(next_m) = next_set_bit_u16(months, month + 1, 12) {
                            month = next_m;
                            day = 1;
                            hour = 0;
                            minute = 0;
                        } else {
                            year += 1;
                            month = next_set_bit_u16(months, 1, 12)?;
                            day = 1;
                            hour = 0;
                            minute = 0;
                        }
                        continue;
                    }

                    // 2. Check day-of-month and day-of-week.
                    let dim = days_in_month(year, month);
                    if day > dim {
                        month += 1;
                        if month > 12 {
                            year += 1;
                            month = 1;
                        }
                        day = 1;
                        hour = 0;
                        minute = 0;
                        continue;
                    }

                    let days_since_epoch = days_from_civil(year, month, day);
                    let wd = weekday_from_days(days_since_epoch);
                    let dom_match = (dom & (1u32 << day)) != 0;
                    let dow_match = (dow & (1u8 << wd)) != 0;
                    let day_ok = match (dom_restricted, dow_restricted) {
                        (true, true) => dom_match || dow_match,
                        (true, false) => dom_match,
                        (false, true) => dow_match,
                        (false, false) => true,
                    };
                    if !day_ok {
                        day += 1;
                        hour = 0;
                        minute = 0;
                        continue;
                    }

                    // 3. Advance hour if needed.
                    if (hours & (1u32 << hour)) == 0 {
                        if let Some(next_h) = next_set_bit_u32(hours, hour + 1, 23) {
                            hour = next_h;
                            minute = 0;
                        } else {
                            day += 1;
                            hour = 0;
                            minute = 0;
                        }
                        continue;
                    }

                    // 4. Advance minute if needed.
                    if (minutes & (1u64 << minute)) == 0 {
                        if let Some(next_min) = next_set_bit_u64(minutes, minute + 1, 59) {
                            minute = next_min;
                        } else {
                            hour += 1;
                            minute = 0;
                            if hour > 23 {
                                day += 1;
                                hour = 0;
                            }
                            continue;
                        }
                    }

                    total_min = epoch_minutes_from_civil(year, month, day, hour, minute)?;
                    return total_min.checked_mul(60_000);
                }
                None
            }
        }
    }
}

/// Parses a human duration string (`500ms`, `30s`, `5m`, `2h`, `1d`) into milliseconds.
pub fn parse_duration_ms(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("duration cannot be empty".into());
    }
    let (num_str, mult): (&str, u64) = if let Some(n) = s.strip_suffix("ms") {
        (n, 1)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1_000)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60_000)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3_600_000)
    } else if let Some(n) = s.strip_suffix('d') {
        (n, 86_400_000)
    } else {
        return Err(format!(
            "invalid duration `{raw}`: expected suffix `ms`, `s`, `m`, `h`, or `d`"
        ));
    };
    let n: u64 = num_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid numeric value in duration `{raw}`"))?;
    n.checked_mul(mult)
        .ok_or_else(|| format!("duration `{raw}` overflows u64 milliseconds"))
}

fn is_unrestricted(field: &str) -> bool {
    field == "*" || field == "*/1"
}

fn parse_field_u64(
    field: &str,
    min: u32,
    max: u32,
    name_fn: Option<fn(&str) -> Option<u32>>,
) -> Result<u64, String> {
    let mut mask = 0u64;
    for part in field.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err(format!("empty segment in cron field `{field}`"));
        }
        let (range_str, step) = if let Some((l, r)) = part.split_once('/') {
            let s: u32 = r
                .parse()
                .map_err(|_| format!("invalid step `{r}` in cron field `{field}`"))?;
            if s == 0 {
                return Err(format!("step cannot be 0 in cron field `{field}`"));
            }
            (l, s)
        } else {
            (part, 1)
        };

        let (start, end) = if range_str == "*" {
            (min, max)
        } else if let Some((a, b)) = range_str.split_once('-') {
            let lo = parse_atom(a, min, max, name_fn)?;
            let hi = parse_atom(b, min, max, name_fn)?;
            if lo > hi {
                return Err(format!(
                    "inverted range `{range_str}` in cron field `{field}`"
                ));
            }
            (lo, hi)
        } else {
            let v = parse_atom(range_str, min, max, name_fn)?;
            if part.contains('/') { (v, max) } else { (v, v) }
        };

        let mut cur = start;
        while cur <= end {
            mask |= 1u64 << cur;
            match cur.checked_add(step) {
                Some(next) => cur = next,
                None => break,
            }
        }
    }
    Ok(mask)
}

fn parse_atom(
    s: &str,
    min: u32,
    max: u32,
    name_fn: Option<fn(&str) -> Option<u32>>,
) -> Result<u32, String> {
    let val = if let Ok(n) = s.parse::<u32>() {
        n
    } else if let Some(f) = name_fn
        && let Some(n) = f(s)
    {
        n
    } else {
        return Err(format!("invalid cron token `{s}`"));
    };
    if val < min || val > max {
        return Err(format!(
            "cron value `{s}` out of allowed range {min}..={max}"
        ));
    }
    Ok(val)
}

fn parse_month_name(s: &str) -> Option<u32> {
    match s.to_ascii_uppercase().as_str() {
        "JAN" => Some(1),
        "FEB" => Some(2),
        "MAR" => Some(3),
        "APR" => Some(4),
        "MAY" => Some(5),
        "JUN" => Some(6),
        "JUL" => Some(7),
        "AUG" => Some(8),
        "SEP" => Some(9),
        "OCT" => Some(10),
        "NOV" => Some(11),
        "DEC" => Some(12),
        _ => None,
    }
}

fn parse_dow_name(s: &str) -> Option<u32> {
    match s.to_ascii_uppercase().as_str() {
        "SUN" => Some(0),
        "MON" => Some(1),
        "TUE" => Some(2),
        "WED" => Some(3),
        "THU" => Some(4),
        "FRI" => Some(5),
        "SAT" => Some(6),
        _ => None,
    }
}

fn next_set_bit_u16(mask: u16, from: u32, max: u32) -> Option<u32> {
    (from..=max).find(|&b| (mask & (1u16 << b)) != 0)
}

fn next_set_bit_u32(mask: u32, from: u32, max: u32) -> Option<u32> {
    (from..=max).find(|&b| (mask & (1u32 << b)) != 0)
}

fn next_set_bit_u64(mask: u64, from: u32, max: u32) -> Option<u32> {
    (from..=max).find(|&b| (mask & (1u64 << b)) != 0)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

/// Howard Hinnant's civil calendar conversion: days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Inverse of [`days_from_civil`]: `(year, month 1..=12, day 1..=31)`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

/// 1970-01-01 was Thursday (4). Returns 0 = Sunday ..= 6 = Saturday.
fn weekday_from_days(days_since_epoch: i64) -> u32 {
    (days_since_epoch + 4).rem_euclid(7) as u32
}

fn civil_from_epoch_minutes(total_min: u64) -> (i64, u32, u32, u32, u32) {
    let days = (total_min / 1440) as i64;
    let rem = (total_min % 1440) as u32;
    let hour = rem / 60;
    let minute = rem % 60;
    let (y, m, d) = civil_from_days(days);
    (y, m, d, hour, minute)
}

fn epoch_minutes_from_civil(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
) -> Option<u64> {
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    (days as u64)
        .checked_mul(1440)?
        .checked_add((hour as u64) * 60 + (minute as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc_ms(y: i64, m: u32, d: u32, hh: u32, mm: u32) -> u64 {
        epoch_minutes_from_civil(y, m, d, hh, mm).unwrap() * 60_000
    }

    #[test]
    fn parses_every_and_shorthands() {
        let s = CronSchedule::parse("@every 5m").unwrap();
        assert_eq!(s.next_after(10_000), Some(310_000));

        let hourly = CronSchedule::parse("@hourly").unwrap();
        let t = utc_ms(2026, 3, 15, 14, 22);
        assert_eq!(hourly.next_after(t), Some(utc_ms(2026, 3, 15, 15, 0)));

        let daily = CronSchedule::parse("@daily").unwrap();
        assert_eq!(daily.next_after(t), Some(utc_ms(2026, 3, 16, 0, 0)));
    }

    #[test]
    fn five_field_steps_and_leap_year() {
        let every_15 = CronSchedule::parse("*/15 * * * *").unwrap();
        let t = utc_ms(2026, 1, 1, 0, 0);
        assert_eq!(every_15.next_after(t), Some(utc_ms(2026, 1, 1, 0, 15)));

        // Feb 29 only hits on leap years (2028 after 2026).
        let leap = CronSchedule::parse("30 6 29 2 *").unwrap();
        assert_eq!(
            leap.next_after(utc_ms(2026, 1, 1, 0, 0)),
            Some(utc_ms(2028, 2, 29, 6, 30))
        );
    }

    #[test]
    fn weekday_names_and_sunday_7() {
        // 2026-01-01 is Thursday (4); Sunday is 2026-01-04.
        let sun = CronSchedule::parse("0 9 * * 7").unwrap();
        assert_eq!(
            sun.next_after(utc_ms(2026, 1, 1, 0, 0)),
            Some(utc_ms(2026, 1, 4, 9, 0))
        );
        let mon_fri = CronSchedule::parse("0 8 * * MON-FRI").unwrap();
        // From Friday 2026-01-02 08:00 -> Monday 2026-01-05 08:00.
        assert_eq!(
            mon_fri.next_after(utc_ms(2026, 1, 2, 8, 0)),
            Some(utc_ms(2026, 1, 5, 8, 0))
        );
    }

    #[test]
    fn rejects_invalid_expressions() {
        assert!(CronSchedule::parse("").is_err());
        assert!(CronSchedule::parse("* * *").is_err());
        assert!(CronSchedule::parse("60 * * * *").is_err());
        assert!(CronSchedule::parse("*/0 * * * *").is_err());
        assert!(CronSchedule::parse("@every 0s").is_err());
    }
}
