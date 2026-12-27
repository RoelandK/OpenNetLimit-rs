use serde::{Deserialize, Serialize};

/// A whole-PC limit that sits a little under the line's real speed, from the highest speed in the
/// traffic history. 0 in a direction means no speed was recorded that way yet.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PcLimitSuggestion {
    pub highest_download_bytes_per_second: i64,
    pub highest_upload_bytes_per_second: i64,
    pub download_bytes_per_second: i64,
    pub upload_bytes_per_second: i64,
}

impl PcLimitSuggestion {
    /// How much of the highest speed to offer. A limit at the full speed leaves the queue with the
    /// router, which is what makes calls stutter.
    pub const PERCENT: i64 = 90;

    pub fn from_highest(highest_download_bytes_per_second: i64, highest_upload_bytes_per_second: i64) -> Self {
        Self {
            highest_download_bytes_per_second,
            highest_upload_bytes_per_second,
            download_bytes_per_second: highest_download_bytes_per_second * Self::PERCENT / 100,
            upload_bytes_per_second: highest_upload_bytes_per_second * Self::PERCENT / 100,
        }
    }

    pub fn new(highest_download_bytes_per_second: i64, highest_upload_bytes_per_second: i64) -> Self {
        Self::from_highest(highest_download_bytes_per_second, highest_upload_bytes_per_second)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggests_ninety_percent() {
        let s = PcLimitSuggestion::from_highest(10_000_000, 1_000_005);
        assert_eq!(s.download_bytes_per_second, 9_000_000);
        assert_eq!(s.upload_bytes_per_second, 900_004);
        let json = serde_json::to_value(s).unwrap();
        assert_eq!(json["highestDownloadBytesPerSecond"], 10_000_000);
        assert_eq!(json["highestUploadBytesPerSecond"], 1_000_005);
        assert_eq!(json["downloadBytesPerSecond"], 9_000_000);
        assert_eq!(json["uploadBytesPerSecond"], 900_004);
        assert!(json.get("percent").is_none());
    }
}
