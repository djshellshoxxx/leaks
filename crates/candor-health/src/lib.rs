// SPDX-License-Identifier: AGPL-3.0-or-later
//! `candor-health`: the health agent and H-MON collector of C-25, as a library
//! (32 §5, IMPL-RM5 S7).
//!
//! * [`CheckId`] / [`Outcome`]: the closed result schema. There is no field that
//!   can carry text.
//! * [`HealthRecord`], [`decode_batch`], [`Collector`]: the wire form and the
//!   strict receiving side.
//! * [`bands`]: values become bands or threshold states before they are a result.
//! * [`Scheduler`]: injected clock and jitter.
//! * [`FailClosed`]: which findings stop what.
//! * [`DailyAggregator`]: source-influenced state, one value per ended UTC day.
//! * [`Agent`]: ties these together. [`Transport`] and [`ActionSink`] are traits;
//!   no network or service control is implemented here.
//! * [`local`]: the checks that need no other unbuilt component.
//!
//! See `README.md` for what is and is not covered.

mod agent;
pub mod bands;
mod catalogue;
mod collector;
mod daily;
pub mod local;
mod outcome;
mod policy;
mod probe;
mod record;
mod schedule;

pub use agent::{
    ActionSink, Agent, Check, PushError, SetupError, SinkError, TickReport, Transport,
};
pub use catalogue::{Cadence, CheckId, applies_to, cadence, is_local_only};
pub use collector::{
    AgentIdentity, Collector, MAX_AGENTS, MAX_BATCH, MAX_BODY, Reject, decode_batch,
};
pub use daily::{DailyAggregator, DailyBand};
pub use outcome::{Bucket, Code, Outcome, Status, allowed};
pub use policy::{Action, Alert, FailClosed, Route, alert};
pub use probe::{OnionFetch, OnionProbe};
pub use record::{AgentVersion, HealthRecord, RecordError, encode_batch};
pub use schedule::{Clock, Jitter, OsJitter, Scheduler, SystemClock};
