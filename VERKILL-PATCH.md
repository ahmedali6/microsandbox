# verkill's fork: live network-policy update

Branch: `verkill/live-network-policy`, forked from upstream
`superradcompany/microsandbox` at `5a348cdee2a2c669c0165a75ec999cd61203544d`.

## Why

Vercel's own Sandbox API — the spec verkill's `core-v2` implements
(`add-sandboxes-to-core-v2`, `add-sandbox-api-full-parity`) — lets a caller mutate a
**running** sandbox's egress policy (`updateSessionNetworkPolicy`) without a restart. So do
E2B and Daytona. microsandbox did not: `NetworkPolicy` was set once at boot
(`WithNetwork`/`SandboxOption`) with no update path, so verkill could only persist a
requested change for the sandbox's *next* boot — a real fidelity gap against every peer
implementation, and against msb's own precedent (it already has exactly this mechanism for
live *secrets* updates).

This patch adds the network-policy equivalent, file-for-file mirroring the existing
`SecretsHandle` live-update mechanism (see `crates/network/lib/secrets/handle.rs`) rather
than inventing a new one.

## What changed

See the commit for the full breakdown. In short:

- `crates/network`: a new `NetworkPolicyHandle` (swappable `Arc<RwLock<Arc<NetworkPolicy>>>`),
  exposed off `SmoltcpNetwork` the same way `secrets_handle()` already is. The plain-TCP and
  TLS-intercepted proxy spawn points load a fresh snapshot per new connection — the same
  granularity and the same file/lines the existing `secrets.load()` call already uses.
- `crates/runtime`: a new `ControlRequest::NetworkPolicyUpdate` on the existing per-sandbox
  control socket, next to `SecretsUpdate`.
- `sdk/rust`, `sdk/go`: a new `update_network_policy`/`UpdateNetworkPolicy` method reaching
  that control request.

## Verification status — be precise about this before relying on it

**Compile-verified, not integration-tested.** Every crate/feature combination this patch
touches was checked with `cargo check` (workspace, all features, and each affected crate
individually) and the Go SDK with `go build`/`go vet` — all clean, and `Cargo.lock` is
untouched (no new dependencies). What was **not** done, because this patch was authored on
macOS with no Linux/KVM host available: booting a real sandbox, calling
`update_network_policy` against its live control socket, and confirming a subsequent
connection actually observes the new policy while an in-flight one does not. That is the
concrete next step before this should be considered production-ready or sent upstream —
run the existing `crates/runtime` control-socket integration tests plus a manual
create → connect → update → verify pass on a real Firecracker/KVM box.

## Known gap deliberately left for follow-up

`DnsInterceptor` and `PortPublisher` (domain-based DNS block/allow rules, and published-port
ingress rules) are constructed once at poll-thread start and still hold a boot-time
`Arc<NetworkPolicy>` snapshot — they were **not** converted to the handle in this pass. A
live policy update reaches plain-TCP and TLS-intercepted egress (the primary case) but not
yet DNS-based domain rules or ingress port-publish rules. Converting those is the same
mechanical change (store the handle instead of a snapshot, `.load()` at their own evaluation
call sites) applied to two more files.

## Using this fork

Not published; there is no crates.io/npm release of this branch. To use it, a Go project
would point `go.mod` at this fork via a `replace` directive once the branch is pushed
somewhere reachable, or vendor the patch directly. verkill's own integration (calling this
from `internal/sandboxruntime`) is tracked as a separate, later step once the patch is
verified on real hardware — see the `add-microsandbox-live-network-policy` OpenSpec change
in the `verkill` repo.
