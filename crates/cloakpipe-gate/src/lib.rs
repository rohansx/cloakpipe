//! The CloakPipe tool gate's decision logic, independent of how a call
//! arrives: may this Agent Release call this tool now?
//!
//! - [`gate`]: [`ToolGate`], the ordered checks (contract, Cedar policy,
//!   approval receipt, operation identity) and their [`Denial`]s.
//! - [`broker`]: files approval requests with an approval broker and fetches
//!   receipts, off the decision path.
//! - [`quorum`]: calls that need several approvers.
//! - [`operations`]: the durable state of side-effecting calls.
//! - [`session`]: the task a call is decided against.
//! - [`events`]: what a decision tells the outside world, and its sinks.
//! - [`witness`]: asks another party to countersign the ledger's epochs.
//!
//! The transports are in `cloakpipe-mcp`, whose interceptor calls the gate,
//! writes the decision ledger and forwards the call. This crate must not
//! depend on it (`tools/check_dep_boundary.sh`).

pub mod broker;
pub mod events;
pub mod gate;
pub mod operations;
pub mod quorum;
pub mod session;
pub mod stop;
pub mod witness;

pub use cloakpipe_policy::Counters;
pub use gate::{ApprovalRequest, ApprovedCall, Authorization, Charge, Denial, GateConfigError, GateMode, OperationKey, ToolGate};
pub use session::Session;
