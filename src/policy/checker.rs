use std::time::SystemTime;

use crate::{Flow, FlowKey};

use super::dsl::{Action, PolicySet, Severity};

pub struct PolicyChecker {
    policies: PolicySet,
}

#[derive(Debug, Clone)]
pub struct Violation {
    pub rule_id: String,
    pub rule_description: String,
    pub severity: Severity,
    pub action: Action,
    pub flow_key: FlowKey,
    pub timestamp: SystemTime,
    pub details: String,
}

impl PolicyChecker {
    pub fn new(policies: PolicySet) -> Self {
        Self { policies }
    }

    pub fn check_flow(&self, flow: &Flow) -> Vec<Violation> {
        let mut violations = Vec::new();
        for rule in &self.policies.rules {
            if !rule.matches(flow) {
                continue;
            }
            match rule.action {
                Action::Deny | Action::Alert => {
                    violations.push(Violation {
                        rule_id: rule.id.clone(),
                        rule_description: rule.description.clone(),
                        severity: rule.severity,
                        action: rule.action,
                        flow_key: flow.key,
                        timestamp: SystemTime::now(),
                        details: format!(
                            "Flow {} matched {} rule '{}'",
                            flow.key,
                            match rule.action {
                                Action::Deny => "DENY",
                                Action::Alert => "ALERT",
                                Action::Allow => "ALLOW",
                            },
                            rule.id,
                        ),
                    });
                }
                Action::Allow => {}
            }
        }
        violations
    }

    pub fn check_flows(&self, flows: &[Flow]) -> Vec<Violation> {
        flows.iter().flat_map(|f| self.check_flow(f)).collect()
    }
}
