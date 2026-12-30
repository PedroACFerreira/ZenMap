//! `zenmap` (`zmap`) — sub-5ms structural codebase map, call-graph refs, blast-radius impact,
//! surgical code slices, and drop-in `ctags`/`etags`/`readtags` accelerator.

pub mod auth;
pub mod cli;
pub(crate) mod companions;
pub mod git;
pub mod index;
pub mod model;
pub mod query;
pub mod scan;
pub(crate) mod self_update;
pub(crate) mod shim;
pub mod simd;
pub(crate) mod stats;
pub mod sys;
pub(crate) mod tools;
pub(crate) mod wrapper;
