use crate::impl_json_enum;

/// How an app shares the whole-PC limit once traffic fills it. Apps that want more than the
/// limit allows split it by weight. An app alone, or one using less than its share, gets what it
/// asks for. Without a whole-PC limit there's nothing to share and it changes nothing.
#[repr(i64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TrafficPriority {
    Low = -1,
    #[default]
    Normal = 0,
    High = 1,
}

impl_json_enum!(TrafficPriority {
    Low = -1,
    Normal = 0,
    High = 1,
});

impl TrafficPriority {
    /// The weight an app's share goes by. Each step is four times the one below it.
    pub fn weight(self) -> i32 {
        match self {
            TrafficPriority::Low => 1,
            TrafficPriority::High => 16,
            TrafficPriority::Normal => 4,
        }
    }
}

pub fn weight_of(priority: TrafficPriority) -> i32 {
    priority.weight()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weights_step_by_four() {
        assert_eq!(weight_of(TrafficPriority::Low), 1);
        assert_eq!(weight_of(TrafficPriority::Normal), 4);
        assert_eq!(weight_of(TrafficPriority::High), 16);
    }

    #[test]
    fn json_accepts_names_and_numbers() {
        assert_eq!(serde_json::from_str::<TrafficPriority>("-1").unwrap(), TrafficPriority::Low);
        assert_eq!(serde_json::from_str::<TrafficPriority>("\"High\"").unwrap(), TrafficPriority::High);
        assert_eq!(serde_json::to_string(&TrafficPriority::Normal).unwrap(), "0");
    }
}
