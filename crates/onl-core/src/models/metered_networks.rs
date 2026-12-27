use super::{AutoPauseConfig, NetworkState, ProfileTriggers};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The networks someone said count as metered whatever Windows says about them, like a phone
/// hotspot Windows takes for ordinary Wi-Fi.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct MeteredNetworks {
    /// Network names as Windows shows them, matched whatever their case.
    pub names: Vec<String>,
}

impl MeteredNetworks {
    pub const MAX_ENTRIES: usize = AutoPauseConfig::MAX_ENTRIES;

    pub fn normalized(&self) -> Self {
        Self {
            names: ProfileTriggers::normalize_networks(&self.names),
        }
    }

    /// What Windows reports, metered as well while the PC is on one of these networks. The rest of
    /// the app goes by the result, so rules and Ask mode need no list of their own.
    pub fn apply_to(&self, network: Option<NetworkState>) -> Option<NetworkState> {
        let network = network?;
        let found = self
            .names
            .iter()
            .find(|name| network.is_on(Some(name.as_str())))
            .cloned();
        match found {
            Some(name) => Some(NetworkState {
                metered: true,
                metered_by_user: Some(name),
                network_names: network.network_names,
            }),
            None => Some(network),
        }
    }

    /// Reads the whole list, which takes the place of the one before.
    pub fn parse(json: &str) -> Result<MeteredNetworks, String> {
        let value: Value = serde_json::from_str(json).map_err(|e| format!("invalid JSON: {e}"))?;
        let Some(object) = value.as_object() else {
            return Err("invalid JSON: expected a JSON object".to_string());
        };
        let raw = object
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("names"))
            .map(|(_, value)| value);
        let Some(raw) = raw else {
            return Err("send the networks' names: {\"names\": [\"My phone\"]}".to_string());
        };
        if raw.is_null() {
            return Err("send the networks' names: {\"names\": [\"My phone\"]}".to_string());
        }
        let Some(items) = raw.as_array() else {
            return Err("invalid JSON: names must be a list".to_string());
        };
        if items.len() > Self::MAX_ENTRIES {
            return Err(format!(
                "the list can hold up to {} networks",
                Self::MAX_ENTRIES
            ));
        }
        let mut names = Vec::with_capacity(items.len());
        for item in items {
            let Some(name) = item.as_str() else {
                return Err("invalid JSON: names must be strings".to_string());
            };
            names.push(name.to_string());
        }
        Ok(Self { names }.normalized())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_applies_and_normalizes() {
        let networks = MeteredNetworks::parse(r#"{"Names":[" My phone ","my phone","Home"]}"#).unwrap();
        assert_eq!(networks.names, vec!["My phone", "Home"]);
        let state = NetworkState {
            metered: false,
            metered_by_user: None,
            network_names: vec!["home".into(), "my phone".into()],
        };
        let applied = networks.apply_to(Some(state)).unwrap();
        assert!(applied.metered);
        assert_eq!(applied.metered_by_user.as_deref(), Some("My phone"));
        assert_eq!(applied.network_names.len(), 2);

        let unmetered = NetworkState {
            metered: false,
            metered_by_user: None,
            network_names: vec!["Other".into()],
        };
        assert_eq!(networks.apply_to(Some(unmetered.clone())), Some(unmetered));
        assert_eq!(networks.apply_to(None), None);
    }

    #[test]
    fn parse_refuses_bad_lists() {
        assert!(MeteredNetworks::parse("{}").unwrap_err().contains("send the networks' names"));
        assert!(MeteredNetworks::parse(r#"{"names":null}"#).unwrap_err().contains("send the networks' names"));
        assert!(MeteredNetworks::parse(r#"{"names":"x"}"#).is_err());
        assert!(MeteredNetworks::parse(r#"{"names":[1]}"#).is_err());
        let many: Vec<String> = (0..129).map(|i| format!("\"n{i}\"")).collect();
        let json = format!("{{\"names\":[{}]}}", many.join(","));
        assert!(MeteredNetworks::parse(&json).unwrap_err().contains("128"));
    }
}
