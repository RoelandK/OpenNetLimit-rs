//! State of the IP names dialog: friendly labels for IPv4/IPv6 addresses from the service.

use onl_core::models::{normalize_ip_name_ip, normalize_ip_name_label, IpNameEntry, IpNamesStatus};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpNameDraftError {
    Address(String),
    Name(String),
}

#[derive(Clone, Debug, Default)]
pub struct IpNamesState {
    pub open: bool,
    pub loaded: bool,
    pub loading: bool,
    pub pending: bool,
    pub rows: Vec<IpNameEntry>,
    pub error: Option<String>,
    pub message: Option<(String, bool)>,
    pub ip_text: String,
    pub name_text: String,
    pub form_error: Option<IpNameDraftError>,
}

impl IpNamesState {
    pub fn reset(&mut self) {
        self.loaded = false;
        self.loading = false;
        self.pending = false;
        self.rows.clear();
        self.error = None;
        self.message = None;
        self.form_error = None;
    }

    pub fn apply_status(&mut self, status: IpNamesStatus) {
        self.rows = status.names;
        self.loaded = true;
        self.loading = false;
        self.pending = false;
        self.error = None;
    }

    pub fn edit(&mut self, ip: &str, name: &str) {
        self.ip_text = ip.to_string();
        self.name_text = name.to_string();
        self.form_error = None;
        self.message = None;
    }

    pub fn validate_draft(&self) -> Result<(String, String), IpNameDraftError> {
        let ip = normalize_ip_name_ip(&self.ip_text).map_err(IpNameDraftError::Address)?;
        let name = normalize_ip_name_label(&self.name_text).map_err(IpNameDraftError::Name)?;
        Ok((ip, name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draft_normalises_and_reports_which_field_is_wrong() {
        let mut state = IpNamesState::default();
        state.edit(" 192.168.1.10 ", " Home server ");
        assert_eq!(
            state.validate_draft().unwrap(),
            ("192.168.1.10".to_string(), "Home server".to_string())
        );
        state.ip_text = "router.local".into();
        assert!(matches!(state.validate_draft(), Err(IpNameDraftError::Address(_))));
        state.ip_text = "2001:0DB8::0010".into();
        state.name_text = "  ".into();
        assert!(matches!(state.validate_draft(), Err(IpNameDraftError::Name(_))));
        state.name_text = "NAS".into();
        assert_eq!(state.validate_draft().unwrap().0, "2001:db8::10");
    }

    #[test]
    fn status_and_reset_update_the_rows() {
        let mut state = IpNamesState {
            open: true,
            loading: true,
            pending: true,
            ..Default::default()
        };
        state.apply_status(IpNamesStatus {
            names: vec![IpNameEntry {
                ip: "192.168.1.10".into(),
                name: "Home server".into(),
            }],
        });
        assert!(state.loaded);
        assert!(!state.loading);
        assert!(!state.pending);
        assert_eq!(state.rows.len(), 1);
        state.open = true;
        state.reset();
        assert!(state.open);
        assert!(state.rows.is_empty());
        assert!(!state.loaded);
    }
}
