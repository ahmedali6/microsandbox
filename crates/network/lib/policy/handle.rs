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
