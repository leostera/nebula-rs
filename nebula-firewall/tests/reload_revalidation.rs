//! `Firewall::reload` promises that existing conntrack entries are
//! revalidated against the new ruleset the next time a packet for the flow
//! arrives. A 16-bit rules version wrapped after exactly 65,536 reloads back
//! to the value an old entry recorded, which admitted the flow without
//! revalidation even though the current rules denied it.
use std::time::Duration;

use nebula_firewall::{
    DropReason, Firewall, FirewallOptions, LocalCidrSpec, Packet, PeerIdentity, PortSpec, Protocol,
    RuleSet, RuleSetBuilder,
};

/// `allow == true` allows inbound TCP port 80; otherwise only port 81.
fn rules(allow: bool) -> RuleSet {
    let mut b = RuleSetBuilder::new(vec!["10.0.0.1/24".parse().unwrap()], false, false);
    let port = if allow { 80 } else { 81 };
    b.add_rule(
        true,
        Protocol::Tcp,
        PortSpec::Single(port),
        vec!["any".into()],
        None,
        None,
        LocalCidrSpec::Unset,
        None,
        None,
    )
    .unwrap();
    b.build()
}

fn verdict_after_reloads(n: u32) -> Result<(), DropReason> {
    let fw = Firewall::new(
        rules(true),
        FirewallOptions {
            tcp_timeout: Duration::from_secs(600),
            udp_timeout: Duration::from_secs(600),
            default_timeout: Duration::from_secs(600),
            in_send_reject: false,
            out_send_reject: false,
            default_local_cidr_any: false,
        },
        vec!["10.0.0.1/24".parse().unwrap()],
        vec![],
    );
    let peer = PeerIdentity {
        name: "peer".into(),
        vpn_networks: vec!["10.0.0.2/32".parse().unwrap()],
        ..Default::default()
    };
    let packet = Packet {
        local_addr: "10.0.0.1".parse().unwrap(),
        remote_addr: "10.0.0.2".parse().unwrap(),
        local_port: 80,
        remote_port: 40000,
        protocol: Protocol::Tcp,
        fragment: false,
    };
    assert_eq!(
        fw.evaluate(packet, true, &peer),
        Ok(()),
        "admitted by the first rules"
    );
    for _ in 0..n {
        fw.reload(rules(false));
    }
    fw.evaluate(packet, true, &peer)
}

#[test]
fn denied_after_65535_reloads() {
    assert_eq!(
        verdict_after_reloads(65_535),
        Err(DropReason::NoMatchingRule)
    );
}

#[test]
fn denied_after_65536_reloads() {
    assert_eq!(
        verdict_after_reloads(65_536),
        Err(DropReason::NoMatchingRule),
        "after 65,536 reloads to rules that deny port 80, the old flow is still admitted"
    );
}

#[test]
fn denied_after_65537_reloads() {
    assert_eq!(
        verdict_after_reloads(65_537),
        Err(DropReason::NoMatchingRule)
    );
}
