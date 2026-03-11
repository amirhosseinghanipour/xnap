use std::time::{Duration, SystemTime};

use dashmap::DashMap;
use uuid::Uuid;

use crate::{Flow, FlowEnrichment, FlowKey, FlowStats, TcpState};

pub struct FlowTable {
    flows: DashMap<FlowKey, Flow>,
}

impl FlowTable {
    pub fn new() -> Self {
        Self {
            flows: DashMap::new(),
        }
    }

    pub fn get_or_create(
        &self,
        key: FlowKey,
        timestamp: SystemTime,
    ) -> dashmap::mapref::one::RefMut<'_, FlowKey, Flow> {
        self.flows.entry(key).or_insert_with(|| Flow {
            id: Uuid::new_v4(),
            key,
            state: TcpState::New,
            first_seen: timestamp,
            last_seen: timestamp,
            stats: FlowStats::default(),
            rtt: None,
            enrichment: FlowEnrichment::default(),
            process: None,
        })
    }

    pub fn get(&self, key: &FlowKey) -> Option<dashmap::mapref::one::Ref<'_, FlowKey, Flow>> {
        self.flows.get(key)
    }

    pub fn get_mut(
        &self,
        key: &FlowKey,
    ) -> Option<dashmap::mapref::one::RefMut<'_, FlowKey, Flow>> {
        self.flows.get_mut(key)
    }

    pub fn remove(&self, key: &FlowKey) -> Option<(FlowKey, Flow)> {
        self.flows.remove(key)
    }

    pub fn expire_idle(&self, timeout: Duration) -> Vec<Flow> {
        let now = SystemTime::now();
        let stale_keys: Vec<FlowKey> = self
            .flows
            .iter()
            .filter_map(|entry| {
                let age = now
                    .duration_since(entry.value().last_seen)
                    .unwrap_or_default();
                if age > timeout {
                    Some(*entry.key())
                } else {
                    None
                }
            })
            .collect();

        let mut expired = Vec::with_capacity(stale_keys.len());
        for key in &stale_keys {
            if let Some((_k, flow)) = self.flows.remove(key) {
                expired.push(flow);
            }
        }
        expired
    }

    pub fn active_count(&self) -> usize {
        self.flows.len()
    }

    pub fn snapshot(&self) -> Vec<Flow> {
        self.flows
            .iter()
            .map(|entry| entry.value().clone())
            .collect()
    }
}

impl Default for FlowTable {
    fn default() -> Self {
        Self::new()
    }
}
