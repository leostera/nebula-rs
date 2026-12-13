use super::*;
use crate::packet::Protocol;
use ephyra::{Config, any, check, check_generator, check_mutator, check_shrinker, gens};

#[derive(Clone, Debug, ephyra::Arbitrary)]
enum Action {
    Record {
        #[ephyra(gen = gens::int(0..=5))]
        flow: usize,
        incoming: bool,
        #[ephyra(gen = gens::int(0..=7))]
        version: u16,
    },
    Remove(#[ephyra(gen = gens::int(0..=5))] usize),
    Advance(#[ephyra(gen = gens::int(0..=11))] u64),
    Lookup(#[ephyra(gen = gens::int(0..=5))] usize),
}

fn supported(actions: &[Action]) -> bool {
    actions.len() <= 40
        && actions.iter().all(|action| match action {
            Action::Record { flow, version, .. } => *flow <= 5 && *version <= 7,
            Action::Remove(flow) | Action::Lookup(flow) => *flow <= 5,
            Action::Advance(seconds) => *seconds <= 11,
        })
}

fn size(actions: &[Action]) -> u64 {
    actions
        .iter()
        .map(|action| {
            1 + match action {
                Action::Record {
                    flow,
                    incoming,
                    version,
                } => *flow as u64 + u64::from(*incoming) + u64::from(*version),
                Action::Remove(flow) | Action::Lookup(flow) => *flow as u64,
                Action::Advance(seconds) => *seconds,
            }
        })
        .sum()
}

fn model_matches(actions: Vec<Action>) {
    let mut conntrack = Conntrack::new();
    let mut model = HashMap::new();
    let mut now = Instant::now();
    let flows = std::array::from_fn::<_, 6, _>(|flow| {
        let (protocol, timeout) = match flow % 3 {
            0 => (Protocol::Tcp, 7),
            1 => (Protocol::Udp, 3),
            _ => (Protocol::Icmp, 11),
        };
        let packet = Packet {
            local_addr: "10.0.0.1".parse().unwrap(),
            remote_addr: "10.0.0.2".parse().unwrap(),
            local_port: flow as u16,
            remote_port: 90,
            protocol,
            fragment: false,
        };
        (packet, Duration::from_secs(timeout))
    });

    for (step, action) in actions.iter().enumerate() {
        match *action {
            Action::Record {
                flow,
                incoming,
                version,
            } => {
                let (packet, timeout) = flows[flow];
                conntrack.record(packet, incoming, version, now, timeout);
                model.insert(packet, (now + timeout, (incoming, version)));
            }
            Action::Remove(flow) => {
                conntrack.remove(&flows[flow].0);
                model.remove(&flows[flow].0);
            }
            Action::Advance(seconds) => now += Duration::from_secs(seconds),
            Action::Lookup(flow) => {
                let packet = flows[flow].0;
                let expected = model
                    .get(&packet)
                    .filter(|(expiry, _)| *expiry > now)
                    .map(|(_, metadata)| *metadata);
                assert_eq!(
                    conntrack.get(&packet, now),
                    expected,
                    "lookup at step {step}"
                );
            }
        }
        model.retain(|_, (expiry, _)| *expiry > now);
        for (packet, _) in flows {
            let expected = model.get(&packet).map(|(_, metadata)| *metadata);
            assert_eq!(
                conntrack.get(&packet, now),
                expected,
                "{packet:?} after step {step}: {action:?}"
            );
        }
    }
}

#[test]
fn ephyra_operation_sequences_match_a_scan_based_model() {
    let actions = || gens::vec(any::<Action>()).len(0..=40);
    let config = Config::default().seed(21654).tests(100);
    check_generator(
        &config.clone().name("conntrack_generator"),
        actions(),
        |xs| supported(xs),
    )
    .assert_passed();
    check_shrinker(
        &config.clone().name("conntrack_shrinker"),
        actions(),
        |xs| supported(xs),
        |xs| size(xs),
    )
    .assert_passed();
    check_mutator(&config.clone().name("conntrack_mutator"), actions(), |xs| {
        supported(xs)
    })
    .assert_passed();
    check(
        &config.name("conntrack_model").tests(1000),
        actions(),
        model_matches,
    )
    .assert_passed();
}
