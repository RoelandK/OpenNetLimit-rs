use serde::{Deserialize, Serialize};

/// The process at the head of a family: a rule that includes the programs it starts covers it, and
/// they follow that rule with it. It may have exited since. `started_at` tells it from a later
/// process with its ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FamilyHead {
    pub process_id: u32,
    pub started_at: i64,
    pub name: String,
    pub path: Option<String>,
}
