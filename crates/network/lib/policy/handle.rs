//! Live-swappable view of the active network egress/ingress policy.
//!
//! Mirrors [`crate::secrets::handle::SecretsHandle`]: proxy layers load the current
//! [`NetworkPolicy`] snapshot when they evaluate a *new* connection or DNS query, so
//! swapping the snapshot here takes effect for all future guest connections without
//! restarting the sandbox. In-flight connections keep the snapshot they started with.
//!
//! This is what backs live `updateSessionNetworkPolicy` (verkill/add-sandbox-api-full-parity):
//! before this, [`NetworkPolicy`] was captured once at boot and never changed, so a policy
//! update could only apply on the sandbox's next boot.

use std::sync::{Arc, RwLock};

use super::NetworkPolicy;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Shared handle to the network policy consumed by the network stack.
///
/// Cloning is cheap; all clones observe the same swappable snapshot.
#[derive(Clone)]
pub struct NetworkPolicyHandle {
    inner: Arc<RwLock<Arc<NetworkPolicy>>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NetworkPolicyHandle {
    /// Create a handle over the boot-time policy.
    pub fn new(policy: NetworkPolicy) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(policy))),
        }
    }

    /// Load the current snapshot. Call this fresh at each new-connection/new-query
    /// evaluation point rather than caching the result, so an [`update`](Self::update)
    /// is observed by the next evaluation.
    pub fn load(&self) -> Arc<NetworkPolicy> {
        self.inner.read().expect("network policy lock poisoned").clone()
    }

    /// Replace the active policy. Takes effect for connections/queries evaluated after
    /// this call; already-established connections are unaffected.
    pub fn update(&self, policy: NetworkPolicy) {
        let mut guard = self.inner.write().expect("network policy lock poisoned");
        *guard = Arc::new(policy);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Action, Destination, Direction};

    /// Cross-language contract pin: the exact JSON verkill's Go runtime emits for
    /// a `custom` policy (see apps/core-v2 sandboxruntime/netpolicy_test.go) must
    /// deserialize into the NetworkPolicy this control op applies. If this breaks,
    /// the Go translator and this serde shape have drifted apart.
    #[test]
    fn deserializes_verkill_go_custom_policy_json() {
        let json = r#"{"default_egress":"deny","default_ingress":"allow","rules":[
            {"direction":"egress","destination":{"cidr":"10.0.0.0/8"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"deny"},
            {"direction":"egress","destination":{"cidr":"1.1.1.1/32"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"},
            {"direction":"egress","destination":{"domain_suffix":"npmjs.org"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"},
            {"direction":"egress","destination":{"domain":"api.github.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"}
        ]}"#;
        let policy: NetworkPolicy = serde_json::from_str(json).expect("valid NetworkPolicy JSON");

        assert_eq!(policy.default_egress, Action::Deny);
        assert_eq!(policy.default_ingress, Action::Allow);
        assert_eq!(policy.rules.len(), 4);

        // Deny precedes allows.
        assert_eq!(policy.rules[0].action, Action::Deny);
        assert!(matches!(policy.rules[0].destination, Destination::Cidr(_)));
        for r in &policy.rules {
            assert_eq!(r.direction, Direction::Egress);
        }
        assert!(matches!(policy.rules[1].destination, Destination::Cidr(_)));
        assert!(matches!(&policy.rules[2].destination, Destination::DomainSuffix(n) if n.as_str() == "npmjs.org"));
        assert!(matches!(&policy.rules[3].destination, Destination::Domain(n) if n.as_str() == "api.github.com"));
    }
}
