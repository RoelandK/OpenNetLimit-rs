//! GeoIP lookups (`Geo/FreeIpApiGeoIpResolver.cs`).

pub mod freeipapi;
pub mod geo_ip_options;

pub use freeipapi::{FreeIpApiGeoIpResolver, IGeoIpResolver};
pub use geo_ip_options::GeoIpOptions;
