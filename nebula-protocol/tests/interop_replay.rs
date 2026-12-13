//! Differential replay-window behaviour against Go Nebula v1.12.0's `Bits`.
//!
//! Loss, reordering and duplication all reach the receive window as a
//! sequence of message counters. The generator places counters relative to
//! the current high-water mark, around word and window boundaries, and mixes
//! the unauthenticated `Check` with the post-decryption `Update`.
use std::process::Command;

use ephyra::{Arbitrary, Config, any, check, classify, gens};
use nebula_protocol::transport::ReplayWindow;
use serde_json::json;

#[path = "../../tests/support/go_oracle.rs"]
mod go_oracle;
use go_oracle::GoOracle;

/// Distances on either side of a 64-bit word, Go's former 1024 window and
/// the 8192 window of v1.12.0.
const STEPS: [u64; 14] = [
    1, 2, 63, 64, 65, 1023, 1024, 1025, 4097, 8191, 8192, 8193, 16_385, 70_000,
];

#[derive(Clone, Copy, Debug, Arbitrary)]
enum Placement {
    /// The next in-order counter.
    Next,
    /// A gap: the packets in between were lost or are still in flight.
    Ahead(#[ephyra(gen = gens::pick_from(STEPS.to_vec()))] u64),
    /// A late or duplicated packet, including the current counter itself.
    Behind(#[ephyra(gen = gens::pick_from([0].into_iter().chain(STEPS).collect()))] u64),
    /// An absolute counter, covering zero and those used by the handshake.
    Low(#[ephyra(gen = gens::int(0..=4))] u64),
}

#[derive(Clone, Copy, Debug, Arbitrary)]
struct Op {
    placement: Placement,
    /// `false` checks the counter without recording it.
    update: bool,
}

#[derive(Clone, Debug, Arbitrary)]
struct Case {
    /// IX completes at message index 2. Smaller values cover partial seeding.
    #[ephyra(gen = gens::int(0..=2))]
    message_index: u64,
    #[ephyra(gen = gens::vec(any::<Op>()).len(1..=64))]
    ops: Vec<Op>,
}

#[test]
#[ignore = "requires the upstream Go oracle built by release.sh"]
fn go_release_ephyra_matches_replay_window_decisions() {
    let executable =
        std::env::var_os("NEBULA_REPLAY_ORACLE").expect("use tests/interop/release.sh");
    let mut oracle =
        GoOracle::start(Command::new(executable).arg("-test.run=^TestRustReplayOracle$"));
    let config = Config::default()
        .name("go_release_replay")
        .seed(1120)
        .tests(2048);
    let report = check(&config, any::<Case>(), |case| {
        let mut window = ReplayWindow::new();
        for counter in 1..=case.message_index {
            window.check_and_update(counter);
        }
        let mut high = case.message_index;
        let mut ops = Vec::new();
        let mut rust = Vec::new();
        let (mut late_accepted, mut rejected) = (false, false);
        for op in &case.ops {
            let counter = match op.placement {
                Placement::Next => high + 1,
                Placement::Ahead(step) => high + step,
                Placement::Behind(step) => high.saturating_sub(step),
                Placement::Low(counter) => counter,
            };
            let accepted = if op.update {
                window.check_and_update(counter)
            } else {
                window.check(counter)
            };
            if op.update && accepted {
                high = high.max(counter);
            }
            late_accepted |=
                matches!(op.placement, Placement::Behind(step) if step > 0) && accepted;
            rejected |= !accepted;
            ops.push(json!({"Counter": counter, "Update": op.update}));
            rust.push(accepted);
        }
        classify(late_accepted, "late packet accepted");
        classify(rejected, "packet rejected");
        classify(high > 1024, "past 1024");
        classify(high > 8192, "window slid");
        let go = oracle.query(json!({"MessageIndex": case.message_index, "Ops": ops}));
        assert_eq!(go, json!(rust), "operations {ops:?}");
    });
    oracle.finish();
    println!("{report}");
    report.assert_passed();
}
