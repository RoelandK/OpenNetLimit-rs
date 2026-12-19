use super::utc_now;
use crate::impl_json_enum;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[repr(i64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum GeoIpStatus {
    Disabled = 0,
    PrivateAddress = 1,
    #[default]
    Unknown = 2,
    Located = 3,
    Error = 4,
}

impl_json_enum!(GeoIpStatus {
    Disabled = 0,
    PrivateAddress = 1,
    Unknown = 2,
    Located = 3,
    Error = 4,
});

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct GeoIpInfo {
    pub ip_address: Option<String>,
    pub status: GeoIpStatus,
    pub country_name: Option<String>,
    pub country_code: Option<String>,
    pub region_name: Option<String>,
    pub city_name: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub time_zone: Option<String>,
    pub asn: Option<String>,
    pub organization: Option<String>,
    pub error: Option<String>,
    pub checked_at: DateTime<Utc>,
    pub from_cache: bool,
}

impl Default for GeoIpInfo {
    fn default() -> Self {
        Self {
            ip_address: None,
            status: GeoIpStatus::Unknown,
            country_name: None,
            country_code: None,
            region_name: None,
            city_name: None,
            latitude: None,
            longitude: None,
            time_zone: None,
            asn: None,
            organization: None,
            error: None,
            checked_at: Utc::now(),
            from_cache: false,
        }
    }
}
