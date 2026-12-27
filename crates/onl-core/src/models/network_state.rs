use serde::{Deserialize, Deserializer, Serialize};
use std::hash::{Hash, Hasher};

fn deserialize_names<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    Ok(Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default())
}

/// The networks the PC is on and whether its internet connection is metered, as Windows reports
/// them. Rules that follow the network apply by it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NetworkState {
    /// Windows counts the connection the PC's traffic goes out on as metered.
    pub metered: bool,
    /// The connected network the user said counts as metered, or None when it isn't on their list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metered_by_user: Option<String>,
    /// The names of the network profiles the PC is connected to.
    #[serde(deserialize_with = "deserialize_names")]
    pub network_names: Vec<String>,
}

impl NetworkState {
    /// Whether one of the connected networks has the name, whatever its case and outer spaces.
    pub fn is_on(&self, name: Option<&str>) -> bool {
        let Some(name) = name else { return false };
        let wanted = name.trim();
        if wanted.is_empty() {
            return false;
        }
        self.network_names
            .iter()
            .any(|network| network.trim().eq_ignore_ascii_case(wanted))
    }
}

impl PartialEq for NetworkState {
    fn eq(&self, other: &Self) -> bool {
        if self.metered != other.metered
            || self.metered_by_user != other.metered_by_user
            || self.network_names.len() != other.network_names.len()
        {
            return false;
        }
        let mut a: Vec<&String> = self.network_names.iter().collect();
        let mut b: Vec<&String> = other.network_names.iter().collect();
        a.sort();
        b.sort();
        a == b
    }
}

impl Eq for NetworkState {}

impl Hash for NetworkState {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.metered.hash(state);
        self.metered_by_user.hash(state);
        let mut names: Vec<&String> = self.network_names.iter().collect();
        names.sort();
        for name in names {
            name.hash(state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_names_match_trimmed_and_case_insensitive() {
        let state = NetworkState {
            metered: true,
            metered_by_user: None,
            network_names: vec!["Home WiFi".into(), "Network 2".into()],
        };
        assert!(state.is_on(Some("  home wifi ")));
        assert!(!state.is_on(Some("CoffeeShop")));
        assert!(!state.is_on(Some("   ")));
        assert!(!state.is_on(None));
    }

    #[test]
    fn equality_ignores_name_order() {
        let a = NetworkState { metered: false, metered_by_user: None, network_names: vec!["A".into(), "B".into()] };
        let b = NetworkState { metered: false, metered_by_user: None, network_names: vec!["B".into(), "A".into()] };
        assert_eq!(a, b);
    }
}
