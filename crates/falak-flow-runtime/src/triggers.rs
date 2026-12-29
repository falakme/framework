//! UTC 5-field cron schedules (coalescing missed ticks by default) and event trigger polling.

use std::sync::Arc;

use falak_contracts::{driver::Statement, identity::RequestContext};
use falak_runtime_native::NativeDriver;

use crate::store::{AcceptTriggerRequest, FlowStore, StoreError};

/// Parsed 5-field UTC cron expression (`min hour dom month dow`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronExpr {
    minutes: Vec<u32>,
    hours: Vec<u32>,
    dom: Vec<u32>,
    months: Vec<u32>,
    dow: Vec<u32>,
}

impl CronExpr {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let fields: Vec<&str> = raw.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(format!(
                "invalid cron `{raw}`: expected 5 UTC fields (min hour dom month dow)"
            ));
        }
        Ok(Self {
            minutes: parse_field(fields[0], 0, 59)?,
            hours: parse_field(fields[1], 0, 23)?,
            dom: parse_field(fields[2], 1, 31)?,
            months: parse_field(fields[3], 1, 12)?,
            dow: parse_field(fields[4], 0, 6)?,
        })
    }

    /// Return the next matching UTC timestamp strictly after `after_ms`, rounded to the minute.
    pub fn next_after_ms(&self, after_ms: i64) -> Option<i64> {
        let mut secs = after_ms.div_euclid(60_000).saturating_add(1) * 60;
        // Search up to 366 days ahead (527,040 minutes).
        for _ in 0..(366 * 24 * 60) {
            let (year, month, day, hour, minute, dow) = civil_from_unix_secs(secs);
            let _ = year;
            if self.months.contains(&month)
                && self.dom.contains(&day)
                && self.dow.contains(&dow)
                && self.hours.contains(&hour)
                && self.minutes.contains(&minute)
            {
                return Some(secs * 1_000);
            }
            secs += 60;
        }
        None
    }
}

fn parse_field(raw: &str, min: u32, max: u32) -> Result<Vec<u32>, String> {
    let mut values = Vec::new();
    for part in raw.split(',') {
        if part == "*" {
            values.extend(min..=max);
            continue;
        }
        if let Some(step_str) = part.strip_prefix("*/") {
            let step: u32 = step_str
                .parse()
                .map_err(|_| format!("invalid cron step `{part}`"))?;
            if step == 0 {
                return Err(format!("cron step cannot be 0 in `{part}`"));
            }
            let mut v = min;
            while v <= max {
                values.push(v);
                v += step;
            }
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            let lo: u32 = a
                .parse()
                .map_err(|_| format!("invalid cron range `{part}`"))?;
            let hi: u32 = b
                .parse()
                .map_err(|_| format!("invalid cron range `{part}`"))?;
            if lo < min || hi > max || lo > hi {
                return Err(format!("cron range out of bounds `{part}`"));
            }
            values.extend(lo..=hi);
            continue;
        }
        let val: u32 = part
            .parse()
            .map_err(|_| format!("invalid cron value `{part}`"))?;
        if val < min || val > max {
            return Err(format!("cron value {val} out of bounds [{min}..={max}]"));
        }
        values.push(val);
    }
    values.sort_unstable();
    values.dedup();
    Ok(values)
}

/// Convert Unix seconds to `(year, month 1..=12, day 1..=31, hour 0..=23, min 0..=59, dow 0=Sun..=6)`.
/// Howard Hinnant's civil-from-days algorithm (UTC, zero external deps).
fn civil_from_unix_secs(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = (rem / 3_600) as u32;
    let minute = ((rem % 3_600) / 60) as u32;
    let dow = (days + 4).rem_euclid(7) as u32; // 1970-01-01 was Thursday (4)

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32, hour, minute, dow)
}

/// Poll an app's Core event outbox using an independent Flow cursor and start matching runs.
/// Never modifies the federation relay cursor.
pub async fn poll_outbox_events(
    app: &str,
    flow_name: &str,
    event_name: &str,
    driver: &Arc<dyn NativeDriver>,
    store: &Arc<dyn FlowStore>,
    now_ms: i64,
) -> Result<usize, StoreError> {
    let consumer = format!("flow:{flow_name}:{event_name}");
    let cursor = store.get_event_cursor(app, &consumer).await?;
    let ctx = RequestContext {
        principal: None,
        request_id: "flow-event-poller".into(),
    };
    let stmt = Statement::new(
        "SELECT seq, id, name, payload FROM _falak_outbox WHERE seq > ? AND name = ? ORDER BY seq LIMIT 50",
        vec![
            falak_contracts::driver::Value::Int64(cursor),
            falak_contracts::driver::Value::Text(event_name.to_string()),
        ],
    );
    let rows = match driver.query(&ctx, stmt).await {
        Ok(r) => r,
        Err(_) => return Ok(0), // App may have no outbox table
    };

    let mut started = 0_usize;
    let mut max_seq = cursor;
    for row in rows.rows {
        let seq = match row.first() {
            Some(falak_contracts::driver::Value::Int64(v)) => *v,
            _ => continue,
        };
        let event_id = match row.get(1) {
            Some(falak_contracts::driver::Value::Text(s)) => s.clone(),
            _ => continue,
        };
        let payload_str = match row.get(3) {
            Some(falak_contracts::driver::Value::Text(s)) => s.clone(),
            _ => "{}".into(),
        };
        let payload: serde_json::Value =
            serde_json::from_str(&payload_str).unwrap_or_else(|_| serde_json::json!({}));
        let res = store
            .accept_trigger(
                AcceptTriggerRequest {
                    app: app.to_string(),
                    tenant: String::new(),
                    flow_name: flow_name.to_string(),
                    source: format!("outbox:{app}:{event_name}"),
                    delivery_key: event_id,
                    input: payload,
                    input_revision: 1,
                    subject: format!("service:flow:{flow_name}"),
                    roles: vec![],
                },
                now_ms,
            )
            .await?;
        if !res.duplicate {
            started += 1;
        }
        if seq > max_seq {
            max_seq = seq;
        }
    }
    if max_seq > cursor {
        store.record_event_cursor(app, &consumer, max_seq).await?;
    }
    Ok(started)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cron_parses_and_advances_utc_minutes() {
        let cron = CronExpr::parse("*/15 * * * *").unwrap();
        let t0 = 1_798_568_600_000_i64; // arbitrary UTC ms
        let t1 = cron.next_after_ms(t0).unwrap();
        assert!(t1 > t0);
        assert_eq!((t1 / 1_000) % 900, 0);
        let t2 = cron.next_after_ms(t1).unwrap();
        assert_eq!(t2 - t1, 900_000);
        assert!(CronExpr::parse("bad").is_err());
    }
}
