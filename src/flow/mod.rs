pub mod table;
pub mod tracker;

pub use table::FlowTable;
pub use tracker::FlowTracker;

use crate::{Flow, FlowKey, TcpState};

#[derive(Debug, Clone)]
pub enum FlowEvent {
    New(FlowKey),
    Updated(FlowKey),
    Expired(Flow),
    StateChange {
        key: FlowKey,
        old: TcpState,
        new: TcpState,
    },
}
