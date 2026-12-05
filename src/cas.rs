//! Čas a datum (systémové hodiny jen tady; knihovna `logicflow-podpis` čas nezná).
//!
//! [en] Time and date (the system clock only here; the `logicflow-podpis` library knows no
//! time).

use std::time::{SystemTime, UNIX_EPOCH};

use logicflow_podpis::Datum;

/// Sekundy od 1. 1. 1970 (UTC) podle systémových hodin.
///
/// [en] Seconds since 1 Jan 1970 (UTC) by the system clock.
pub fn unix_ted() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Dnešní datum (UTC).
///
/// [en] Today's date (UTC).
pub fn dnes() -> Datum {
    Datum::z_unixu(unix_ted()).unwrap_or_else(|| Datum::nove(1970, 1, 1).expect("platné datum"))
}

/// Čas ve tvaru `RRRR-MM-DDThh:mm:ssZ` (UTC), jak ho používá PREMIS (`eventDateTime`).
///
/// [en] Time as `YYYY-MM-DDThh:mm:ssZ` (UTC), as PREMIS uses it (`eventDateTime`).
pub fn iso_utc(sekundy: i64) -> String {
    let den = Datum::z_unixu(sekundy).unwrap_or_else(|| Datum::nove(1970, 1, 1).expect("datum"));
    let v_dni = sekundy.rem_euclid(86_400);
    format!(
        "{den}T{:02}:{:02}:{:02}Z",
        v_dni / 3600,
        v_dni % 3600 / 60,
        v_dni % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_cas() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(1_796_342_400), "2026-12-04T00:00:00Z");
        assert_eq!(iso_utc(1_796_342_400 + 3661), "2026-12-04T01:01:01Z");
    }
}
