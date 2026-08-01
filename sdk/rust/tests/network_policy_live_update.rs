//! Integration test for `SandboxHandle::update_network_policy` — the live
//! network-policy update this patch adds (verkill add-sandbox-api-full-parity /
//! add-microsandbox-live-network-policy).
//!
//! Boots one sandbox with a default-deny policy, confirms an IP outside the
//! allow-list is blocked, then calls `update_network_policy` on the SAME
//! running sandbox (no stop/restart) to switch to a policy that allows it,
//! and confirms the running sandbox now reaches it — without ever
//! recreating the VM.
//!
//! Rules target raw IPs (not domains): `DnsInterceptor` still enforces a
//! boot-time policy snapshot (documented follow-up in this patch), so a
//! domain-based rule's DNS resolution wouldn't reflect a live update. Using
//! `Destination::Cidr` isolates the TCP/TLS-proxy layer this patch does make
//! live, from the DNS layer it deliberately doesn't touch yet.
//!
//! Requires KVM (or libkrun on macOS, HVF-backed) — same requirement as the
//! existing `domain_policy.rs` suite. Run via:
//!
//!     cargo nextest run -p microsandbox --tests --run-ignored=only -E 'test(live_update)'

use microsandbox::{NetworkPolicy, Sandbox};
use microsandbox_network::policy::{Action, Destination, Direction, PortRange, Protocol, Rule};
use test_utils::msb_test;

const CURL_FAIL: &str = "FAIL";

// Two Cloudflare anycast IPs (always-up, valid TLS for either) in distinct
// /32s so a per-IP allow rule cleanly distinguishes them.
const IP_ALLOWED_AT_BOOT: &str = "1.1.1.1";
const IP_ALLOWED_LIVE: &str = "1.0.0.1";

fn allow_ip_https(ip: &str) -> Rule {
    Rule {
        direction: Direction::Egress,
        destination: Destination::Cidr(format!("{ip}/32").parse().expect("valid CIDR")),
        protocols: vec![Protocol::Tcp],
        ports: vec![PortRange::single(443)],
        action: Action::Allow,
    }
}

fn allow_domain_https(domain: &str) -> Rule {
    Rule {
        direction: Direction::Egress,
        destination: Destination::Domain(domain.parse().expect("valid domain")),
        protocols: vec![Protocol::Tcp],
        ports: vec![PortRange::single(443)],
        action: Action::Allow,
    }
}

fn allow_domain_suffix_https(suffix: &str) -> Rule {
    Rule {
        direction: Direction::Egress,
        destination: Destination::DomainSuffix(suffix.parse().expect("valid domain suffix")),
        protocols: vec![Protocol::Tcp],
        ports: vec![PortRange::single(443)],
        action: Action::Allow,
    }
}

async fn setup_alpine(name: &str, policy: NetworkPolicy) -> Sandbox {
    let mut policy = policy;
    // apk needs to resolve + reach the alpine mirror at boot; unrelated to
    // the live-update surface under test, so it stays domain-based.
    policy
        .rules
        .insert(0, allow_domain_suffix_https(".alpinelinux.org"));
    let sb = Sandbox::builder(name)
        .image("mirror.gcr.io/library/alpine")
        .cpus(1)
        .memory(512)
        .network(|n| n.policy(policy))
        .replace()
        .create()
        .await
        .expect("create sandbox");
    sb.shell("apk add --quiet --no-progress curl >/dev/null 2>&1")
        .await
        .expect("install curl");
    sb
}

async fn stop_and_remove(name: &str) {
    let handle = Sandbox::get(name).await.expect("get");
    handle.stop().await.expect("stop");
    let _ = Sandbox::remove(name).await;
}

async fn probe_https(sb: &Sandbox, ip: &str) -> String {
    let url = format!("https://{ip}/");
    let cmd = format!(
        "tmp=$(mktemp); \
         code=$(curl -sS --max-time 30 -o /dev/null -w '%{{http_code}}' {url} 2>\"$tmp\"); \
         exit=$?; \
         err=$(tr '\\n' ' ' <\"$tmp\"; rm -f \"$tmp\"); \
         case \"$code\" in \
             000|\"\") printf 'FAIL exit=%s err=%s' \"$exit\" \"$err\" ;; \
             *) printf '%s' \"$code\" ;; \
         esac"
    );
    match sb.shell(&cmd).await {
        Ok(out) => out.stdout().unwrap_or_default().trim().to_string(),
        Err(err) => format!("{CURL_FAIL} exec={err}"),
    }
}

async fn probe_https_with_retry(sb: &Sandbox, ip: &str) -> String {
    let mut last = String::new();
    for _ in 0..3 {
        last = probe_https(sb, ip).await;
        if reached_server(&last) {
            return last;
        }
    }
    last
}

fn reached_server(probe_output: &str) -> bool {
    probe_output.len() == 3 && probe_output.chars().all(|c| c.is_ascii_digit())
}

fn curl_failed(probe_output: &str) -> bool {
    probe_output.starts_with(CURL_FAIL)
}

/// The core claim under test: a policy update reaches a *running* sandbox.
/// Boot with default-deny (only one IP allowed), confirm a second IP is
/// blocked, then live-update to a policy that also allows it — on the SAME
/// sandbox, no stop/recreate — and confirm it now succeeds.
#[msb_test]
async fn update_network_policy_takes_effect_on_running_sandbox() {
    let name = "net-live-update-basic";
    let initial = NetworkPolicy {
        default_egress: Action::Deny,
        default_ingress: Action::Allow,
        rules: vec![allow_ip_https(IP_ALLOWED_AT_BOOT)],
    };
    let sb = setup_alpine(name, initial).await;

    // Baseline: the boot-allowed IP works, the live-only IP is denied.
    let allowed_before = probe_https_with_retry(&sb, IP_ALLOWED_AT_BOOT).await;
    assert!(
        reached_server(&allowed_before),
        "{IP_ALLOWED_AT_BOOT} should be allowed under the boot policy: got `{allowed_before}`"
    );
    let live_before = probe_https(&sb, IP_ALLOWED_LIVE).await;
    assert!(
        curl_failed(&live_before),
        "{IP_ALLOWED_LIVE} should be denied under the boot policy: got `{live_before}`"
    );

    // Live update: same running sandbox, no stop/recreate. Widen the policy
    // to also allow the second IP.
    let updated = NetworkPolicy {
        default_egress: Action::Deny,
        default_ingress: Action::Allow,
        rules: vec![
            allow_ip_https(IP_ALLOWED_AT_BOOT),
            allow_ip_https(IP_ALLOWED_LIVE),
        ],
    };
    let handle = Sandbox::get(name).await.expect("get handle for live update");
    handle
        .update_network_policy(updated)
        .await
        .expect("update_network_policy should succeed against a running sandbox");

    // The SAME sandbox (never restarted) must now reach the second IP.
    let live_after = probe_https_with_retry(&sb, IP_ALLOWED_LIVE).await;
    assert!(
        reached_server(&live_after),
        "{IP_ALLOWED_LIVE} should be allowed after the live policy update, on the same running \
         sandbox (no restart): got `{live_after}`"
    );

    // And the previously-allowed IP is unaffected by the update.
    let allowed_after = probe_https_with_retry(&sb, IP_ALLOWED_AT_BOOT).await;
    assert!(
        reached_server(&allowed_after),
        "{IP_ALLOWED_AT_BOOT} should remain allowed after the update: got `{allowed_after}`"
    );

    stop_and_remove(name).await;
}

/// Domain-based rules go live too. This is the case the DNS-interceptor
/// conversion unblocks: boot allows only cloudflare.com (so example.com fails
/// to even resolve — DNS-time deny), then a live update adds example.com and
/// the same running sandbox resolves + reaches it, no restart.
#[msb_test]
async fn update_network_policy_takes_effect_on_domain_rules() {
    let name = "net-live-update-domain";
    let initial = NetworkPolicy {
        default_egress: Action::Deny,
        default_ingress: Action::Allow,
        rules: vec![allow_domain_https("cloudflare.com")],
    };
    let sb = setup_alpine(name, initial).await;

    let cf_before = probe_https_with_retry(&sb, "cloudflare.com").await;
    assert!(
        reached_server(&cf_before),
        "cloudflare.com should be allowed under the boot policy: got `{cf_before}`"
    );
    let ex_before = probe_https(&sb, "example.com").await;
    assert!(
        curl_failed(&ex_before),
        "example.com should be denied (DNS-time) under the boot policy: got `{ex_before}`"
    );

    let updated = NetworkPolicy {
        default_egress: Action::Deny,
        default_ingress: Action::Allow,
        rules: vec![
            allow_domain_https("cloudflare.com"),
            allow_domain_https("example.com"),
        ],
    };
    let handle = Sandbox::get(name).await.expect("get handle for live update");
    handle
        .update_network_policy(updated)
        .await
        .expect("update_network_policy should succeed against a running sandbox");

    let ex_after = probe_https_with_retry(&sb, "example.com").await;
    assert!(
        reached_server(&ex_after),
        "example.com should resolve + be reachable after the live domain-rule update, on the \
         same running sandbox (no restart): got `{ex_after}`"
    );

    stop_and_remove(name).await;
}

/// The narrowing direction: a live update can also revoke access that was
/// allowed at boot, on the same running sandbox.
#[msb_test]
async fn update_network_policy_can_narrow_access() {
    let name = "net-live-update-narrow";
    let initial = NetworkPolicy {
        default_egress: Action::Deny,
        default_ingress: Action::Allow,
        rules: vec![
            allow_ip_https(IP_ALLOWED_AT_BOOT),
            allow_ip_https(IP_ALLOWED_LIVE),
        ],
    };
    let sb = setup_alpine(name, initial).await;

    let live_before = probe_https_with_retry(&sb, IP_ALLOWED_LIVE).await;
    assert!(
        reached_server(&live_before),
        "{IP_ALLOWED_LIVE} should be allowed under the boot policy: got `{live_before}`"
    );

    // Live update: revoke the second IP, keep the first.
    let narrowed = NetworkPolicy {
        default_egress: Action::Deny,
        default_ingress: Action::Allow,
        rules: vec![allow_ip_https(IP_ALLOWED_AT_BOOT)],
    };
    let handle = Sandbox::get(name).await.expect("get handle for live update");
    handle
        .update_network_policy(narrowed)
        .await
        .expect("update_network_policy should succeed against a running sandbox");

    let live_after = probe_https(&sb, IP_ALLOWED_LIVE).await;
    assert!(
        curl_failed(&live_after),
        "{IP_ALLOWED_LIVE} should be denied after the live update revoked it: got `{live_after}`"
    );

    let allowed_after = probe_https_with_retry(&sb, IP_ALLOWED_AT_BOOT).await;
    assert!(
        reached_server(&allowed_after),
        "{IP_ALLOWED_AT_BOOT} should remain allowed after the update: got `{allowed_after}`"
    );

    stop_and_remove(name).await;
}
