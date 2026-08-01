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

## Verification status

**Integration-tested against a real running sandbox, on macOS (HVF/libkrun).** Every
crate/feature combination compiles clean (`cargo check`, workspace + all features + each
affected crate individually) and the Go SDK builds/vets clean; `Cargo.lock` is untouched.

Beyond that, `sdk/rust/tests/network_policy_live_update.rs` boots a real sandbox, confirms a
boot-denied destination is blocked, calls `update_network_policy` against the running
sandbox's live control socket (no restart), and confirms the same sandbox now reaches it — for
IP/CIDR rules, for **domain rules** (the DNS-time case, see below), and the reverse (narrowing
access on a running sandbox). All three tests pass individually:

```
MSB_PATH=$(pwd)/target/debug/msb MSB_LIBKRUNFW_PATH=~/.microsandbox/lib/libkrunfw.5.dylib \
  MSB_TEST_ISOLATE_HOME=1 cargo test -p microsandbox --test network_policy_live_update \
  -- --ignored --exact <test_name>
```

Two environment quirks to know about when running these locally:

- **`MSB_PATH` must point at your rebuilt binary, and it must carry the hypervisor
  entitlement.** `cargo build` output isn't signed; without
  `codesign --force --sign - --entitlements msb-entitlements.plist target/debug/msb`, VM
  creation fails with `VmSetup(VmCreate)`.
- **Tests must run one-per-process** (e.g. `cargo nextest`, not installed in the environment
  this was verified in) — running both tests in the same `libtest` process races on the
  isolated home's sqlite db. This is a pre-existing limitation of `test-utils`'s isolation
  helper, not something this patch introduced.

## Coverage — all rule kinds are live

A live policy update reaches every evaluation path:

- **Plain-TCP and TLS-intercepted egress** — the proxy spawn points `.load()` per new
  connection (the original pass).
- **Domain-based DNS rules** — `DnsForwarder` (behind `DnsInterceptor`) now holds the
  `NetworkPolicyHandle` and `.load()`s per query, so a live update that adds/removes a
  `Domain`/`DomainSuffix` rule changes DNS-time resolution on the running sandbox.
  `update_network_policy_takes_effect_on_domain_rules` verifies this end to end.
- **Published-port ingress** — `PortPublisher`'s TCP/UDP listener tasks `.load()` per
  accept/datagram before `evaluate_ingress`.

The earlier boot-time-snapshot gap (DNS + ingress) is closed; the two subsystems take the
handle from `smoltcp_poll_loop` instead of a frozen `Arc<NetworkPolicy>`.

## Using this fork

Not published; there is no crates.io/npm release of this branch. To use it, a Go project
would point `go.mod` at this fork via a `replace` directive once the branch is pushed
somewhere reachable, or vendor the patch directly. verkill's own integration (calling this
from `internal/sandboxruntime`) is tracked as a separate, later step — see the
`add-microsandbox-live-network-policy` OpenSpec change in the `verkill` repo.
