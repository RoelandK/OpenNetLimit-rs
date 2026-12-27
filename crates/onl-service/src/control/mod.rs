//! Control plane state shared between the service host, the pipe server and the REST API.
//!
//! `EngineWorker`, `Program` and `PeriodicMaintenanceRunner` are intentionally not part of
//! this crate yet; the next wave wires the engine pieces into [`ControlPlaneState`] and
//! implements [`crate::backend::ServiceBackend`] on top of them.

pub mod control_plane;
pub mod lifecycle;
pub mod program_rules;
pub mod save_problems;

pub use control_plane::ControlPlaneState;
pub use lifecycle::EnginePauseState;
pub use program_rules::{RuleExplanation, RuleStanding};
pub use save_problems::{RequestTrack, SaveProblems};
