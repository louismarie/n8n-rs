use crate::error::EngineError;
use chrono::{
    DateTime, Datelike, Duration, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, TimeZone,
    Timelike, Utc, Weekday,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Default cap on catch-up executions when recovering from schedule misfires.
pub const DEFAULT_MAX_CATCH_UP: usize = 10;
/// Hard safety upper bound on catch-up executions per misfire evaluation.
pub const MAX_CATCH_UP_HARD_CAP: usize = 1_000;
/// Maximum search horizon (in years) for finding the next cron occurrence (covers leap years).
const MAX_SEARCH_YEARS: i32 = 8;

/// Policy governing how missed cron occurrences between `last_run` and `now` are recovered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MisfirePolicy {
    /// Drop all missed firings strictly in the past; only run if the current instant matches.
    #[default]
    Skip,
    /// Coalesce any number of missed occurrences into a single immediate firing (latest missed slot).
    RunOnce,
    /// Replay missed occurrences in chronological order, strictly bounded by `max_catch_up`.
    CatchUp { max_catch_up: usize },
}

impl MisfirePolicy {
    /// Parses a misfire policy name (`skip`, `run-once`/`run_once`/`coalesce`, `catch-up`/`catch_up`).
    pub fn parse(name: &str, max_catch_up: Option<usize>) -> Result<Self, EngineError> {
        let norm = name.trim().to_ascii_lowercase().replace('_', "-");
        match norm.as_str() {
            "" | "skip" | "ignore" => Ok(Self::Skip),
            "run-once" | "runonce" | "coalesce" => Ok(Self::RunOnce),
            "catch-up" | "catchup" | "fire-all" => {
                let raw = max_catch_up.unwrap_or(DEFAULT_MAX_CATCH_UP);
                if raw == 0 {
                    return Err(EngineError::InvalidInput(
                        "max_catch_up for catch-up misfire policy must be >= 1".into(),
                    ));
                }
                Ok(Self::CatchUp {
                    max_catch_up: raw.min(MAX_CATCH_UP_HARD_CAP),
                })
            }
            other => Err(EngineError::InvalidInput(format!(
                "unknown misfire policy '{other}': expected skip, run-once, or catch-up"
            ))),
        }
    }

    /// Canonical kebab-case policy label.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Skip => "skip",
            Self::RunOnce => "run-once",
            Self::CatchUp { .. } => "catch-up",
        }
    }
}

/// DST rule family for pure-Rust deterministic timezone calculations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DstRule {
    /// No Daylight Saving Time; constant offset year-round.
    None,
    /// US/Canada rule (since 2007): 2nd Sunday of March 02:00 local -> +1h,
    /// 1st Sunday of November 02:00 local -> -1h.
    UsCanada,
    /// EU/UK rule: last Sunday of March 01:00 UTC -> +1h,
    /// last Sunday of October 01:00 UTC -> -1h.
    Europe,
    /// Australia (Sydney/Melbourne): 1st Sunday of October 02:00 local -> +1h,
    /// 1st Sunday of April 03:00 local -> -1h.
    AustraliaEast,
    /// New Zealand (Auckland): last Sunday of September 02:00 local -> +1h,
    /// 1st Sunday of April 03:00 local -> -1h.
    NewZealand,
}

/// Timezone definition supporting `UTC`, fixed numeric offsets (`+02:00`, `-05:30`),
/// and DST-observing IANA timezone names (`America/New_York`, `Europe/Paris`, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleTimezone {
    name: String,
    standard_offset_secs: i32,
    dst_offset_secs: i32,
    rule: DstRule,
}

/// Result of resolving a local wall-clock [`NaiveDateTime`] in a [`ScheduleTimezone`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalTimeResolution {
    /// Unambiguous local wall time mapping to one UTC instant.
    Single {
        utc: DateTime<Utc>,
        offset_secs: i32,
        is_dst: bool,
    },
    /// Nonexistent local wall time skipped during a spring-forward DST jump.
    /// `transition_utc` is the exact first valid UTC instant immediately after the gap.
    Gap {
        transition_utc: DateTime<Utc>,
        offset_after_secs: i32,
        is_dst_after: bool,
    },
    /// Repeated local wall time occurring twice during a fall-back DST transition.
    /// `earliest_utc` is the first (DST) occurrence; `latest_utc` is the second (standard) occurrence.
    Ambiguous {
        earliest_utc: DateTime<Utc>,
        earliest_offset_secs: i32,
        latest_utc: DateTime<Utc>,
        latest_offset_secs: i32,
    },
}

impl Default for ScheduleTimezone {
    fn default() -> Self {
        Self::utc()
    }
}

impl ScheduleTimezone {
    /// Returns the UTC timezone.
    pub fn utc() -> Self {
        Self {
            name: "UTC".to_string(),
            standard_offset_secs: 0,
            dst_offset_secs: 0,
            rule: DstRule::None,
        }
    }

    /// Canonical name of this timezone (e.g. `UTC`, `America/New_York`, `+02:00`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Parses a timezone string: `UTC`/`GMT`/`Z`, fixed offset (`+02:00`, `-0500`, `UTC+5:30`),
    /// or major IANA timezone names (including DST-aware US, Europe, Australia, NZ zones).
    pub fn parse(spec: &str) -> Result<Self, EngineError> {
        let trimmed = spec.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("utc")
            || trimmed.eq_ignore_ascii_case("etc/utc")
            || trimmed.eq_ignore_ascii_case("gmt")
            || trimmed.eq_ignore_ascii_case("etc/gmt")
            || trimmed.eq_ignore_ascii_case("z")
        {
            return Ok(Self::utc());
        }

        // Fixed offset parsing: `+02:00`, `-05:30`, `+0200`, `UTC+2`, `UTC-04:00`, `GMT+1`
        let offset_candidate = trimmed
            .strip_prefix("UTC")
            .or_else(|| trimmed.strip_prefix("utc"))
            .or_else(|| trimmed.strip_prefix("GMT"))
            .or_else(|| trimmed.strip_prefix("gmt"))
            .unwrap_or(trimmed);
        if offset_candidate.starts_with('+') || offset_candidate.starts_with('-') {
            let secs = parse_fixed_offset_secs(offset_candidate)?;
            return Ok(Self {
                name: format_offset_label(secs),
                standard_offset_secs: secs,
                dst_offset_secs: secs,
                rule: DstRule::None,
            });
        }

        // POSIX Etc/GMT+N (note inverted sign per IANA spec: Etc/GMT+5 == UTC-5)
        if let Some(etc) = trimmed
            .strip_prefix("Etc/GMT")
            .or_else(|| trimmed.strip_prefix("etc/gmt"))
        {
            if let Ok(hours) = etc.parse::<i32>() {
                if (-14..=12).contains(&hours) {
                    let secs = -hours * 3600;
                    return Ok(Self {
                        name: trimmed.to_string(),
                        standard_offset_secs: secs,
                        dst_offset_secs: secs,
                        rule: DstRule::None,
                    });
                }
            }
        }

        let norm = trimmed.to_ascii_lowercase();
        let resolved = match norm.as_str() {
            // US & Canada (DST)
            "america/new_york" | "us/eastern" => {
                ("America/New_York", -5 * 3600, -4 * 3600, DstRule::UsCanada)
            }
            "america/toronto" => ("America/Toronto", -5 * 3600, -4 * 3600, DstRule::UsCanada),
            "america/detroit" => ("America/Detroit", -5 * 3600, -4 * 3600, DstRule::UsCanada),
            "america/chicago" | "us/central" => {
                ("America/Chicago", -6 * 3600, -5 * 3600, DstRule::UsCanada)
            }
            "america/winnipeg" => ("America/Winnipeg", -6 * 3600, -5 * 3600, DstRule::UsCanada),
            "america/denver" | "us/mountain" => {
                ("America/Denver", -7 * 3600, -6 * 3600, DstRule::UsCanada)
            }
            "america/edmonton" => ("America/Edmonton", -7 * 3600, -6 * 3600, DstRule::UsCanada),
            "america/los_angeles" | "us/pacific" => (
                "America/Los_Angeles",
                -8 * 3600,
                -7 * 3600,
                DstRule::UsCanada,
            ),
            "america/vancouver" => ("America/Vancouver", -8 * 3600, -7 * 3600, DstRule::UsCanada),
            "america/anchorage" => ("America/Anchorage", -9 * 3600, -8 * 3600, DstRule::UsCanada),
            "america/phoenix" => ("America/Phoenix", -7 * 3600, -7 * 3600, DstRule::None),
            "pacific/honolulu" => ("Pacific/Honolulu", -10 * 3600, -10 * 3600, DstRule::None),

            // Europe (DST)
            "europe/london" | "gb" => ("Europe/London", 0, 3600, DstRule::Europe),
            "europe/dublin" => ("Europe/Dublin", 0, 3600, DstRule::Europe),
            "europe/lisbon" => ("Europe/Lisbon", 0, 3600, DstRule::Europe),
            "europe/paris" => ("Europe/Paris", 3600, 2 * 3600, DstRule::Europe),
            "europe/berlin" => ("Europe/Berlin", 3600, 2 * 3600, DstRule::Europe),
            "europe/madrid" => ("Europe/Madrid", 3600, 2 * 3600, DstRule::Europe),
            "europe/rome" => ("Europe/Rome", 3600, 2 * 3600, DstRule::Europe),
            "europe/amsterdam" => ("Europe/Amsterdam", 3600, 2 * 3600, DstRule::Europe),
            "europe/brussels" => ("Europe/Brussels", 3600, 2 * 3600, DstRule::Europe),
            "europe/zurich" => ("Europe/Zurich", 3600, 2 * 3600, DstRule::Europe),
            "europe/vienna" => ("Europe/Vienna", 3600, 2 * 3600, DstRule::Europe),
            "europe/prague" => ("Europe/Prague", 3600, 2 * 3600, DstRule::Europe),
            "europe/warsaw" => ("Europe/Warsaw", 3600, 2 * 3600, DstRule::Europe),
            "europe/stockholm" => ("Europe/Stockholm", 3600, 2 * 3600, DstRule::Europe),
            "europe/oslo" => ("Europe/Oslo", 3600, 2 * 3600, DstRule::Europe),
            "europe/copenhagen" => ("Europe/Copenhagen", 3600, 2 * 3600, DstRule::Europe),
            "europe/helsinki" => ("Europe/Helsinki", 2 * 3600, 3 * 3600, DstRule::Europe),
            "europe/athens" => ("Europe/Athens", 2 * 3600, 3 * 3600, DstRule::Europe),
            "europe/bucharest" => ("Europe/Bucharest", 2 * 3600, 3 * 3600, DstRule::Europe),
            "europe/sofia" => ("Europe/Sofia", 2 * 3600, 3 * 3600, DstRule::Europe),
            "europe/istanbul" => ("Europe/Istanbul", 3 * 3600, 3 * 3600, DstRule::None),

            // Asia, South America & Pacific
            "asia/dubai" => ("Asia/Dubai", 4 * 3600, 4 * 3600, DstRule::None),
            "asia/kolkata" | "asia/calcutta" => (
                "Asia/Kolkata",
                5 * 3600 + 1800,
                5 * 3600 + 1800,
                DstRule::None,
            ),
            "asia/bangkok" => ("Asia/Bangkok", 7 * 3600, 7 * 3600, DstRule::None),
            "asia/singapore" => ("Asia/Singapore", 8 * 3600, 8 * 3600, DstRule::None),
            "asia/shanghai" | "asia/hong_kong" | "asia/taipei" => {
                (trimmed, 8 * 3600, 8 * 3600, DstRule::None)
            }
            "asia/tokyo" => ("Asia/Tokyo", 9 * 3600, 9 * 3600, DstRule::None),
            "asia/seoul" => ("Asia/Seoul", 9 * 3600, 9 * 3600, DstRule::None),
            "australia/sydney" => (
                "Australia/Sydney",
                10 * 3600,
                11 * 3600,
                DstRule::AustraliaEast,
            ),
            "australia/melbourne" => (
                "Australia/Melbourne",
                10 * 3600,
                11 * 3600,
                DstRule::AustraliaEast,
            ),
            "australia/brisbane" => ("Australia/Brisbane", 10 * 3600, 10 * 3600, DstRule::None),
            "pacific/auckland" => (
                "Pacific/Auckland",
                12 * 3600,
                13 * 3600,
                DstRule::NewZealand,
            ),
            "america/sao_paulo" => ("America/Sao_Paulo", -3 * 3600, -3 * 3600, DstRule::None),
            "america/mexico_city" => ("America/Mexico_City", -6 * 3600, -6 * 3600, DstRule::None),
            "america/bogota" => ("America/Bogota", -5 * 3600, -5 * 3600, DstRule::None),
            "africa/johannesburg" => ("Africa/Johannesburg", 2 * 3600, 2 * 3600, DstRule::None),
            "africa/lagos" => ("Africa/Lagos", 3600, 3600, DstRule::None),
            _ => {
                return Err(EngineError::InvalidInput(format!(
                    "unsupported timezone '{trimmed}': use UTC, fixed offset (+/-HH:MM), or a supported IANA zone (e.g. America/New_York, Europe/Paris, Asia/Tokyo)"
                )));
            }
        };

        Ok(Self {
            name: resolved.0.to_string(),
            standard_offset_secs: resolved.1,
            dst_offset_secs: resolved.2,
            rule: resolved.3,
        })
    }

    /// Returns `(offset_seconds, is_dst)` active at `utc`.
    pub fn offset_at_utc(&self, utc: DateTime<Utc>) -> (i32, bool) {
        if self.rule == DstRule::None || self.standard_offset_secs == self.dst_offset_secs {
            return (self.standard_offset_secs, false);
        }
        let year = utc.year();
        let is_dst = match self.rule {
            DstRule::None => false,
            DstRule::UsCanada => {
                let Some(start) = us_dst_start_utc(year, self.standard_offset_secs) else {
                    return (self.standard_offset_secs, false);
                };
                let Some(end) = us_dst_end_utc(year, self.dst_offset_secs) else {
                    return (self.standard_offset_secs, false);
                };
                utc >= start && utc < end
            }
            DstRule::Europe => {
                let Some(start) = eu_dst_start_utc(year) else {
                    return (self.standard_offset_secs, false);
                };
                let Some(end) = eu_dst_end_utc(year) else {
                    return (self.standard_offset_secs, false);
                };
                utc >= start && utc < end
            }
            DstRule::AustraliaEast => {
                // Southern hemisphere: DST spans Oct..Apr across year boundary
                let Some(end_apr) = au_dst_end_utc(year, self.dst_offset_secs) else {
                    return (self.standard_offset_secs, false);
                };
                let Some(start_oct) = au_dst_start_utc(year, self.standard_offset_secs) else {
                    return (self.standard_offset_secs, false);
                };
                utc < end_apr || utc >= start_oct
            }
            DstRule::NewZealand => {
                let Some(end_apr) = nz_dst_end_utc(year, self.dst_offset_secs) else {
                    return (self.standard_offset_secs, false);
                };
                let Some(start_sep) = nz_dst_start_utc(year, self.standard_offset_secs) else {
                    return (self.standard_offset_secs, false);
                };
                utc < end_apr || utc >= start_sep
            }
        };
        if is_dst {
            (self.dst_offset_secs, true)
        } else {
            (self.standard_offset_secs, false)
        }
    }

    /// Converts a UTC instant to its local wall-clock [`NaiveDateTime`] plus `(offset_secs, is_dst)`.
    pub fn utc_to_local(&self, utc: DateTime<Utc>) -> (NaiveDateTime, i32, bool) {
        let (offset_secs, is_dst) = self.offset_at_utc(utc);
        let local = (utc + Duration::seconds(i64::from(offset_secs))).naive_utc();
        (local, offset_secs, is_dst)
    }

    /// Formats a UTC instant in this timezone as RFC 3339 with explicit offset.
    pub fn format_local_rfc3339(&self, utc: DateTime<Utc>) -> String {
        let (offset_secs, _) = self.offset_at_utc(utc);
        match FixedOffset::east_opt(offset_secs) {
            Some(off) => utc
                .with_timezone(&off)
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
            None => utc.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        }
    }

    /// Resolves a local wall-clock [`NaiveDateTime`] into UTC, accurately detecting
    /// spring-forward DST gaps and fall-back DST ambiguities.
    pub fn resolve_local(&self, local: NaiveDateTime) -> LocalTimeResolution {
        if self.rule == DstRule::None || self.standard_offset_secs == self.dst_offset_secs {
            let utc = DateTime::<Utc>::from_naive_utc_and_offset(
                local - Duration::seconds(i64::from(self.standard_offset_secs)),
                Utc,
            );
            return LocalTimeResolution::Single {
                utc,
                offset_secs: self.standard_offset_secs,
                is_dst: false,
            };
        }

        let cand_dst_utc = DateTime::<Utc>::from_naive_utc_and_offset(
            local - Duration::seconds(i64::from(self.dst_offset_secs)),
            Utc,
        );
        let cand_std_utc = DateTime::<Utc>::from_naive_utc_and_offset(
            local - Duration::seconds(i64::from(self.standard_offset_secs)),
            Utc,
        );

        let dst_valid = self.offset_at_utc(cand_dst_utc) == (self.dst_offset_secs, true);
        let std_valid = self.offset_at_utc(cand_std_utc) == (self.standard_offset_secs, false);

        match (dst_valid, std_valid) {
            (true, false) => LocalTimeResolution::Single {
                utc: cand_dst_utc,
                offset_secs: self.dst_offset_secs,
                is_dst: true,
            },
            (false, true) => LocalTimeResolution::Single {
                utc: cand_std_utc,
                offset_secs: self.standard_offset_secs,
                is_dst: false,
            },
            (true, true) => {
                // Fall-back overlap: both DST and standard offsets map to this wall-clock time.
                if cand_dst_utc <= cand_std_utc {
                    LocalTimeResolution::Ambiguous {
                        earliest_utc: cand_dst_utc,
                        earliest_offset_secs: self.dst_offset_secs,
                        latest_utc: cand_std_utc,
                        latest_offset_secs: self.standard_offset_secs,
                    }
                } else {
                    LocalTimeResolution::Ambiguous {
                        earliest_utc: cand_std_utc,
                        earliest_offset_secs: self.standard_offset_secs,
                        latest_utc: cand_dst_utc,
                        latest_offset_secs: self.dst_offset_secs,
                    }
                }
            }
            (false, false) => {
                // Spring-forward gap: wall-clock time does not exist. Find the exact transition UTC.
                let year = local.year();
                let transition_utc = self
                    .spring_transition_utc(year)
                    .unwrap_or(cand_dst_utc.max(cand_std_utc));
                let (off_after, is_dst_after) = self.offset_at_utc(transition_utc);
                LocalTimeResolution::Gap {
                    transition_utc,
                    offset_after_secs: off_after,
                    is_dst_after,
                }
            }
        }
    }

    fn spring_transition_utc(&self, year: i32) -> Option<DateTime<Utc>> {
        match self.rule {
            DstRule::None => None,
            DstRule::UsCanada => us_dst_start_utc(year, self.standard_offset_secs),
            DstRule::Europe => eu_dst_start_utc(year),
            DstRule::AustraliaEast => au_dst_start_utc(year, self.standard_offset_secs),
            DstRule::NewZealand => nz_dst_start_utc(year, self.standard_offset_secs),
        }
    }
}

fn nth_weekday_of_month(year: i32, month: u32, weekday: Weekday, nth: u32) -> Option<NaiveDate> {
    let first = NaiveDate::from_ymd_opt(year, month, 1)?;
    let diff =
        (weekday.num_days_from_sunday() as i32 - first.weekday().num_days_from_sunday() as i32 + 7)
            % 7;
    let day = 1 + diff as u32 + nth.saturating_sub(1) * 7;
    NaiveDate::from_ymd_opt(year, month, day)
}

fn last_weekday_of_month(year: i32, month: u32, weekday: Weekday) -> Option<NaiveDate> {
    let last_day = days_in_month(year, month);
    let last = NaiveDate::from_ymd_opt(year, month, last_day)?;
    let diff =
        (last.weekday().num_days_from_sunday() as i32 - weekday.num_days_from_sunday() as i32 + 7)
            % 7;
    NaiveDate::from_ymd_opt(year, month, last_day.saturating_sub(diff as u32))
}

fn us_dst_start_utc(year: i32, std_offset_secs: i32) -> Option<DateTime<Utc>> {
    let date = nth_weekday_of_month(year, 3, Weekday::Sun, 2)?;
    let local = date.and_hms_opt(2, 0, 0)?;
    Some(DateTime::<Utc>::from_naive_utc_and_offset(
        local - Duration::seconds(i64::from(std_offset_secs)),
        Utc,
    ))
}

fn us_dst_end_utc(year: i32, dst_offset_secs: i32) -> Option<DateTime<Utc>> {
    let date = nth_weekday_of_month(year, 11, Weekday::Sun, 1)?;
    let local = date.and_hms_opt(2, 0, 0)?;
    Some(DateTime::<Utc>::from_naive_utc_and_offset(
        local - Duration::seconds(i64::from(dst_offset_secs)),
        Utc,
    ))
}

fn eu_dst_start_utc(year: i32) -> Option<DateTime<Utc>> {
    let date = last_weekday_of_month(year, 3, Weekday::Sun)?;
    let dt = date.and_hms_opt(1, 0, 0)?;
    Some(DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc))
}

fn eu_dst_end_utc(year: i32) -> Option<DateTime<Utc>> {
    let date = last_weekday_of_month(year, 10, Weekday::Sun)?;
    let dt = date.and_hms_opt(1, 0, 0)?;
    Some(DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc))
}

fn au_dst_start_utc(year: i32, std_offset_secs: i32) -> Option<DateTime<Utc>> {
    let date = nth_weekday_of_month(year, 10, Weekday::Sun, 1)?;
    let local = date.and_hms_opt(2, 0, 0)?;
    Some(DateTime::<Utc>::from_naive_utc_and_offset(
        local - Duration::seconds(i64::from(std_offset_secs)),
        Utc,
    ))
}

fn au_dst_end_utc(year: i32, dst_offset_secs: i32) -> Option<DateTime<Utc>> {
    let date = nth_weekday_of_month(year, 4, Weekday::Sun, 1)?;
    let local = date.and_hms_opt(3, 0, 0)?;
    Some(DateTime::<Utc>::from_naive_utc_and_offset(
        local - Duration::seconds(i64::from(dst_offset_secs)),
        Utc,
    ))
}

fn nz_dst_start_utc(year: i32, std_offset_secs: i32) -> Option<DateTime<Utc>> {
    let date = last_weekday_of_month(year, 9, Weekday::Sun)?;
    let local = date.and_hms_opt(2, 0, 0)?;
    Some(DateTime::<Utc>::from_naive_utc_and_offset(
        local - Duration::seconds(i64::from(std_offset_secs)),
        Utc,
    ))
}

fn nz_dst_end_utc(year: i32, dst_offset_secs: i32) -> Option<DateTime<Utc>> {
    let date = nth_weekday_of_month(year, 4, Weekday::Sun, 1)?;
    let local = date.and_hms_opt(3, 0, 0)?;
    Some(DateTime::<Utc>::from_naive_utc_and_offset(
        local - Duration::seconds(i64::from(dst_offset_secs)),
        Utc,
    ))
}

fn parse_fixed_offset_secs(raw: &str) -> Result<i32, EngineError> {
    let sign = if raw.starts_with('+') {
        1
    } else if raw.starts_with('-') {
        -1
    } else {
        return Err(EngineError::InvalidInput(format!(
            "invalid timezone offset '{raw}'"
        )));
    };
    let rest = raw.get(1..).unwrap_or("");
    let (hours, mins) =
        if let Some((h, m)) = rest.split_once(':') {
            let hv = h.parse::<i32>().map_err(|_| {
                EngineError::InvalidInput(format!("invalid timezone offset '{raw}'"))
            })?;
            let mv = m.parse::<i32>().map_err(|_| {
                EngineError::InvalidInput(format!("invalid timezone offset '{raw}'"))
            })?;
            (hv, mv)
        } else if rest.len() == 4 {
            let hv = rest.get(..2).unwrap_or("").parse::<i32>().map_err(|_| {
                EngineError::InvalidInput(format!("invalid timezone offset '{raw}'"))
            })?;
            let mv = rest.get(2..4).unwrap_or("").parse::<i32>().map_err(|_| {
                EngineError::InvalidInput(format!("invalid timezone offset '{raw}'"))
            })?;
            (hv, mv)
        } else {
            let hv = rest.parse::<i32>().map_err(|_| {
                EngineError::InvalidInput(format!("invalid timezone offset '{raw}'"))
            })?;
            (hv, 0)
        };
    if hours > 14 || mins >= 60 || (hours == 14 && mins > 0) {
        return Err(EngineError::InvalidInput(format!(
            "timezone offset '{raw}' out of range (-14:00..=+14:00)"
        )));
    }
    Ok(sign * (hours * 3600 + mins * 60))
}

fn format_offset_label(secs: i32) -> String {
    let sign = if secs < 0 { '-' } else { '+' };
    let abs = secs.unsigned_abs();
    let h = abs / 3600;
    let m = (abs % 3600) / 60;
    format!("{sign}{h:02}:{m:02}")
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

/// A single resolved cron firing instant in both UTC and local timezone representations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledOccurrence {
    #[serde(skip)]
    pub utc: DateTime<Utc>,
    pub utc_rfc3339: String,
    pub local_rfc3339: String,
    pub timezone: String,
    pub utc_offset_seconds: i32,
    pub is_dst: bool,
    pub dst_adjusted: bool,
}

impl ScheduledOccurrence {
    fn from_utc(utc: DateTime<Utc>, tz: &ScheduleTimezone, dst_adjusted: bool) -> Self {
        let (offset_secs, is_dst) = tz.offset_at_utc(utc);
        Self {
            utc,
            utc_rfc3339: utc.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            local_rfc3339: tz.format_local_rfc3339(utc),
            timezone: tz.name().to_string(),
            utc_offset_seconds: offset_secs,
            is_dst,
            dst_adjusted,
        }
    }
}

/// Deterministic evaluation outcome for a cron misfire window `(last_run, now]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MisfireDecision {
    pub cron_expression: String,
    pub timezone: String,
    pub policy: String,
    pub last_run_utc: String,
    pub now_utc: String,
    pub missed_total: usize,
    pub skipped_count: usize,
    pub to_fire: Vec<ScheduledOccurrence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_scheduled: Option<ScheduledOccurrence>,
}

/// Compiled 5-field or 6-field (seconds) cron schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
    raw_expression: String,
    has_seconds_field: bool,
    seconds: BTreeSet<u32>,
    minutes: BTreeSet<u32>,
    hours: BTreeSet<u32>,
    dom: BTreeSet<u32>,
    months: BTreeSet<u32>,
    dow: BTreeSet<u32>,
    dom_wildcard: bool,
    dow_wildcard: bool,
}

impl CronSchedule {
    /// Parses a 5-field (`min hour dom month dow`), 6-field (`sec min hour dom month dow`),
    /// or macro (`@hourly`, `@daily`, `@midnight`, `@weekly`, `@monthly`, `@yearly`, `@annually`, `@minutely`)
    /// cron expression.
    pub fn parse(expr: &str) -> Result<Self, EngineError> {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            return Err(EngineError::InvalidWorkflow(
                "cron expression must not be empty".into(),
            ));
        }

        let (expanded, macro_used) = match trimmed.to_ascii_lowercase().as_str() {
            "@yearly" | "@annually" => ("0 0 0 1 1 *", true),
            "@monthly" => ("0 0 0 1 * *", true),
            "@weekly" => ("0 0 0 * * 0", true),
            "@daily" | "@midnight" => ("0 0 0 * * *", true),
            "@hourly" => ("0 0 * * * *", true),
            "@minutely" => ("0 * * * * *", true),
            _ => (trimmed, false),
        };

        let fields: Vec<&str> = expanded.split_whitespace().collect();
        let (has_seconds_field, sec_str, min_str, hour_str, dom_str, month_str, dow_str) =
            match fields.len() {
                5 => (
                    false,
                    "0",
                    fields.first().copied().unwrap_or(""),
                    fields.get(1).copied().unwrap_or(""),
                    fields.get(2).copied().unwrap_or(""),
                    fields.get(3).copied().unwrap_or(""),
                    fields.get(4).copied().unwrap_or(""),
                ),
                6 => (
                    !macro_used,
                    fields.first().copied().unwrap_or(""),
                    fields.get(1).copied().unwrap_or(""),
                    fields.get(2).copied().unwrap_or(""),
                    fields.get(3).copied().unwrap_or(""),
                    fields.get(4).copied().unwrap_or(""),
                    fields.get(5).copied().unwrap_or(""),
                ),
                other => {
                    return Err(EngineError::InvalidWorkflow(format!(
                        "cron expression '{expr}' must have 5 or 6 fields (got {other})"
                    )));
                }
            };

        let seconds = parse_cron_field(sec_str, 0, 59, None, false)?;
        let minutes = parse_cron_field(min_str, 0, 59, None, false)?;
        let hours = parse_cron_field(hour_str, 0, 23, None, false)?;
        let dom = parse_cron_field(dom_str, 1, 31, None, false)?;
        let months = parse_cron_field(month_str, 1, 12, Some(parse_month_name), false)?;
        let raw_dow = parse_cron_field(dow_str, 0, 7, Some(parse_dow_name), true)?;
        let mut dow = BTreeSet::new();
        for d in raw_dow {
            dow.insert(if d == 7 { 0 } else { d });
        }

        let dom_wildcard = dom_str == "*" || dom_str == "?";
        let dow_wildcard = dow_str == "*" || dow_str == "?";

        Ok(Self {
            raw_expression: trimmed.to_string(),
            has_seconds_field,
            seconds,
            minutes,
            hours,
            dom,
            months,
            dow,
            dom_wildcard,
            dow_wildcard,
        })
    }

    /// Original expression string supplied to [`CronSchedule::parse`].
    pub fn expression(&self) -> &str {
        &self.raw_expression
    }

    /// Returns `true` if the expression explicitly specified a 6-field seconds column.
    pub fn has_seconds_field(&self) -> bool {
        self.has_seconds_field
    }

    /// Evaluates whether a UTC timestamp matches this schedule in UTC.
    /// For 5-field expressions, seconds are ignored when checking minute-level matching
    /// (preserving compatibility with `cron_matches(expr, dt)`).
    pub fn matches_utc(&self, dt: DateTime<Utc>) -> bool {
        self.matches_in_timezone(dt, &ScheduleTimezone::utc())
    }

    /// Evaluates whether a UTC timestamp matches this schedule in `tz`.
    pub fn matches_in_timezone(&self, dt: DateTime<Utc>, tz: &ScheduleTimezone) -> bool {
        let (local, _, _) = tz.utc_to_local(dt);
        if self.has_seconds_field && !self.seconds.contains(&local.second()) {
            return false;
        }
        self.matches_local_ymdhms(
            local.year(),
            local.month(),
            local.day(),
            local.hour(),
            local.minute(),
            if self.has_seconds_field {
                local.second()
            } else {
                0
            },
        )
    }

    fn matches_local_date(&self, date: NaiveDate) -> bool {
        let dom_ok = self.dom.contains(&date.day());
        let dow_val = date.weekday().num_days_from_sunday();
        let dow_ok = self.dow.contains(&dow_val);
        if !self.dom_wildcard && !self.dow_wildcard {
            dom_ok || dow_ok
        } else {
            dom_ok && dow_ok
        }
    }

    fn matches_local_ymdhms(
        &self,
        year: i32,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        second: u32,
    ) -> bool {
        if !self.months.contains(&month)
            || !self.hours.contains(&hour)
            || !self.minutes.contains(&minute)
            || !self.seconds.contains(&second)
        {
            return false;
        }
        let Some(date) = NaiveDate::from_ymd_opt(year, month, day) else {
            return false;
        };
        self.matches_local_date(date)
    }

    /// Computes the next strictly-after (`> after_utc`) occurrence in timezone `tz`.
    ///
    /// DST guarantees:
    /// - **Fall-back overlap** (repeated local hour): fires **strictly once** at the earliest
    ///   (DST) occurrence, never double-firing.
    /// - **Spring-forward gap** (skipped local hour): fires once at the transition instant
    ///   immediately exiting the gap, flagged with `dst_adjusted = true`.
    pub fn next_after(
        &self,
        after_utc: DateTime<Utc>,
        tz: &ScheduleTimezone,
    ) -> Result<Option<ScheduledOccurrence>, EngineError> {
        let truncated_after = truncate_to_second(after_utc);
        // Start scanning local wall-clock candidates starting slightly before `after_utc`
        // (by 2 hours) to ensure we never miss an ambiguous fall-back or transition edge,
        // while strictly filtering final UTC instants by `candidate_utc > truncated_after`.
        let (local_start_hint, _, _) = tz.utc_to_local(truncated_after);
        let start_search = local_start_hint - Duration::hours(2);
        let max_year = local_start_hint.year().saturating_add(MAX_SEARCH_YEARS);

        let mut year = start_search.year();
        let mut month = start_search.month();
        let mut day = start_search.day();
        let mut hour = start_search.hour();
        let mut minute = start_search.minute();
        let mut second = start_search.second();

        let mut best_occ: Option<ScheduledOccurrence> = None;

        while year <= max_year {
            // Find next matching month >= `month`
            let Some(&next_month) = self.months.range(month..).next() else {
                year = year.saturating_add(1);
                month = 1;
                day = 1;
                hour = 0;
                minute = 0;
                second = 0;
                continue;
            };
            if next_month != month {
                month = next_month;
                day = 1;
                hour = 0;
                minute = 0;
                second = 0;
            }

            let dim = days_in_month(year, month);
            if day > dim {
                month += 1;
                if month > 12 {
                    year = year.saturating_add(1);
                    month = 1;
                }
                day = 1;
                hour = 0;
                minute = 0;
                second = 0;
                continue;
            }

            let Some(date) = NaiveDate::from_ymd_opt(year, month, day) else {
                day += 1;
                hour = 0;
                minute = 0;
                second = 0;
                continue;
            };

            if !self.matches_local_date(date) {
                day += 1;
                hour = 0;
                minute = 0;
                second = 0;
                continue;
            }

            // Find next matching hour >= `hour`
            let Some(&next_hour) = self.hours.range(hour..).next() else {
                day += 1;
                hour = 0;
                minute = 0;
                second = 0;
                continue;
            };
            if next_hour != hour {
                hour = next_hour;
                minute = 0;
                second = 0;
            }

            // Find next matching minute >= `minute`
            let Some(&next_minute) = self.minutes.range(minute..).next() else {
                hour += 1;
                minute = 0;
                second = 0;
                if hour > 23 {
                    day += 1;
                    hour = 0;
                }
                continue;
            };
            if next_minute != minute {
                minute = next_minute;
                second = 0;
            }

            // Find next matching second >= `second`
            let Some(&next_second) = self.seconds.range(second..).next() else {
                minute += 1;
                second = 0;
                if minute > 59 {
                    hour += 1;
                    minute = 0;
                    if hour > 23 {
                        day += 1;
                        hour = 0;
                    }
                }
                continue;
            };
            second = next_second;

            if let Some(time) = NaiveTime::from_hms_opt(hour, minute, second) {
                let local_dt = NaiveDateTime::new(date, time);
                let (cand_utc, dst_adjusted) = match tz.resolve_local(local_dt) {
                    LocalTimeResolution::Single { utc, .. } => (utc, false),
                    LocalTimeResolution::Ambiguous { earliest_utc, .. } => {
                        // Fall-back DST: fire strictly ONCE on the earliest occurrence.
                        (earliest_utc, false)
                    }
                    LocalTimeResolution::Gap { transition_utc, .. } => {
                        // Spring-forward DST: shift nonexistent local slot to gap exit.
                        (transition_utc, true)
                    }
                };

                if cand_utc > truncated_after {
                    let occ = ScheduledOccurrence::from_utc(cand_utc, tz, dst_adjusted);
                    match &best_occ {
                        Some(prev) if prev.utc <= occ.utc => {}
                        _ => best_occ = Some(occ),
                    }
                    // If we are safely beyond any 2-hour DST shift window from `best_occ`,
                    // no later wall-clock time can map to an earlier UTC instant.
                    if let Some(ref b) = best_occ {
                        if cand_utc >= b.utc + Duration::hours(2) || !dst_adjusted {
                            // Even for non-adjusted times, wait only if we're within 2 hours
                            // of a potential gap/overlap; otherwise return immediately.
                            let safe_bound = b.utc + Duration::hours(2);
                            if cand_utc >= safe_bound {
                                return Ok(best_occ);
                            }
                        }
                    }
                }
            }

            // Advance by 1 second to explore the next slot
            second += 1;
            if second > 59 {
                second = 0;
                minute += 1;
                if minute > 59 {
                    minute = 0;
                    hour += 1;
                    if hour > 23 {
                        hour = 0;
                        day += 1;
                    }
                }
            }

            // If we already found a candidate and our wall-clock scan has passed 3 hours
            // beyond `best_occ`'s local time, we can return early.
            if let Some(ref b) = best_occ {
                if let Some(cur_date) = NaiveDate::from_ymd_opt(year, month, day.min(dim)) {
                    let cur_naive = NaiveDateTime::new(
                        cur_date,
                        NaiveTime::from_hms_opt(hour.min(23), minute.min(59), second.min(59))
                            .unwrap_or_default(),
                    );
                    let (best_local, _, _) = tz.utc_to_local(b.utc);
                    if cur_naive >= best_local + Duration::hours(3) {
                        return Ok(best_occ);
                    }
                }
            }
        }

        Ok(best_occ)
    }

    /// Computes the next `count` strictly-increasing occurrences after `after_utc` in timezone `tz`.
    pub fn next_n(
        &self,
        after_utc: DateTime<Utc>,
        count: usize,
        tz: &ScheduleTimezone,
    ) -> Result<Vec<ScheduledOccurrence>, EngineError> {
        let capped = count.min(10_000);
        let mut results = Vec::with_capacity(capped);
        let mut cursor = truncate_to_second(after_utc);
        for _ in 0..capped {
            match self.next_after(cursor, tz)? {
                Some(occ) => {
                    cursor = occ.utc;
                    results.push(occ);
                }
                None => break,
            }
        }
        Ok(results)
    }

    /// Evaluates misfire recovery for the half-open window `(last_run_utc, now_utc]` under `policy`.
    pub fn evaluate_misfire_window(
        &self,
        tz: &ScheduleTimezone,
        last_run_utc: DateTime<Utc>,
        now_utc: DateTime<Utc>,
        policy: MisfirePolicy,
    ) -> Result<MisfireDecision, EngineError> {
        let last_trunc = truncate_to_second(last_run_utc);
        let now_trunc = truncate_to_second(now_utc);

        let mut missed: Vec<ScheduledOccurrence> = Vec::new();
        let mut overflow_missed: usize = 0;
        let scan_cap = MAX_CATCH_UP_HARD_CAP.saturating_mul(2);

        if now_trunc > last_trunc {
            let mut cursor = last_trunc;
            while let Some(occ) = self.next_after(cursor, tz)? {
                if occ.utc > now_trunc {
                    break;
                }
                cursor = occ.utc;
                if missed.len() < scan_cap {
                    missed.push(occ);
                } else {
                    // For RunOnce we only care about the latest missed slot, so keep updating tail
                    if matches!(policy, MisfirePolicy::RunOnce) {
                        if let Some(last) = missed.last_mut() {
                            *last = occ;
                        }
                    }
                    overflow_missed = overflow_missed.saturating_add(1);
                    if overflow_missed >= 50_000 {
                        break;
                    }
                }
            }
        }

        let missed_total = missed.len().saturating_add(overflow_missed);
        let (to_fire, skipped_count) = match policy {
            MisfirePolicy::Skip => {
                // Only fire if an occurrence falls on `now_trunc` itself; all earlier missed slots are skipped.
                let exact_now: Vec<ScheduledOccurrence> =
                    missed.into_iter().filter(|o| o.utc == now_trunc).collect();
                let skipped = missed_total.saturating_sub(exact_now.len());
                (exact_now, skipped)
            }
            MisfirePolicy::RunOnce => {
                if let Some(latest) = missed.into_iter().last() {
                    let skipped = missed_total.saturating_sub(1);
                    (vec![latest], skipped)
                } else {
                    (Vec::new(), 0)
                }
            }
            MisfirePolicy::CatchUp { max_catch_up } => {
                let cap = max_catch_up.clamp(1, MAX_CATCH_UP_HARD_CAP);
                let fired: Vec<ScheduledOccurrence> = missed.into_iter().take(cap).collect();
                let skipped = missed_total.saturating_sub(fired.len());
                (fired, skipped)
            }
        };

        let next_scheduled = self.next_after(now_trunc, tz)?;

        Ok(MisfireDecision {
            cron_expression: self.raw_expression.clone(),
            timezone: tz.name().to_string(),
            policy: policy.as_str().to_string(),
            last_run_utc: last_trunc.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            now_utc: now_trunc.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            missed_total,
            skipped_count,
            to_fire,
            next_scheduled,
        })
    }
}

fn truncate_to_second(dt: DateTime<Utc>) -> DateTime<Utc> {
    Utc.timestamp_opt(dt.timestamp(), 0).single().unwrap_or(dt)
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

fn parse_cron_atom(
    raw: &str,
    min: u32,
    max: u32,
    namer: Option<fn(&str) -> Option<u32>>,
) -> Result<u32, EngineError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EngineError::InvalidWorkflow(
            "empty cron field value".into(),
        ));
    }
    let val = if let Ok(n) = trimmed.parse::<u32>() {
        n
    } else if let Some(f) = namer {
        f(trimmed).ok_or_else(|| {
            EngineError::InvalidWorkflow(format!("invalid cron token '{trimmed}'"))
        })?
    } else {
        return Err(EngineError::InvalidWorkflow(format!(
            "invalid cron token '{trimmed}'"
        )));
    };
    if val < min || val > max {
        return Err(EngineError::InvalidWorkflow(format!(
            "cron value {val} out of range [{min}..={max}]"
        )));
    }
    Ok(val)
}

fn parse_cron_field(
    field: &str,
    min: u32,
    max: u32,
    namer: Option<fn(&str) -> Option<u32>>,
    is_dow: bool,
) -> Result<BTreeSet<u32>, EngineError> {
    let mut set = BTreeSet::new();
    for raw_part in field.split(',') {
        let part = raw_part.trim();
        if part.is_empty() {
            return Err(EngineError::InvalidWorkflow(format!(
                "empty item in cron field '{field}'"
            )));
        }

        let (base, step) = if let Some((b, s)) = part.split_once('/') {
            let step_val = s.trim().parse::<u32>().map_err(|_| {
                EngineError::InvalidWorkflow(format!("invalid cron step '{s}' in '{field}'"))
            })?;
            if step_val == 0 {
                return Err(EngineError::InvalidWorkflow(format!(
                    "cron step must be >= 1 in '{field}'"
                )));
            }
            (b.trim(), step_val)
        } else {
            (part, 1u32)
        };

        if base == "*" || base == "?" {
            let mut v = min;
            while v <= max {
                set.insert(v);
                match v.checked_add(step) {
                    Some(next) => v = next,
                    None => break,
                }
            }
        } else if let Some((a_str, b_str)) = base.split_once('-') {
            let start = parse_cron_atom(a_str, min, max, namer)?;
            let mut end = parse_cron_atom(b_str, min, max, namer)?;
            // Allow `FRI-SUN` / `MON-SUN` where named `SUN` at range end means 7 (Sunday)
            if is_dow && end == 0 && start > 0 && b_str.trim().eq_ignore_ascii_case("SUN") {
                end = 7;
            }
            if start > end {
                return Err(EngineError::InvalidWorkflow(format!(
                    "invalid reversed cron range '{base}' in '{field}'"
                )));
            }
            let mut v = start;
            while v <= end {
                set.insert(v);
                match v.checked_add(step) {
                    Some(next) => v = next,
                    None => break,
                }
            }
        } else {
            let start = parse_cron_atom(base, min, max, namer)?;
            if part.contains('/') {
                let mut v = start;
                while v <= max {
                    set.insert(v);
                    match v.checked_add(step) {
                        Some(next) => v = next,
                        None => break,
                    }
                }
            } else {
                set.insert(start);
            }
        }
    }

    if set.is_empty() {
        return Err(EngineError::InvalidWorkflow(format!(
            "cron field '{field}' matched no values"
        )));
    }
    Ok(set)
}
