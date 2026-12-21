#![cfg(kani)]

use crate::recall::{DEFAULT_RECALL_LIMIT, clamp_limit};

#[kani::proof]
fn recall_limit_bounds() {
    let requested: usize = kani::any();
    let actual = clamp_limit(requested);
    assert!(actual >= 1);
    assert!(actual <= DEFAULT_RECALL_LIMIT);
}

#[kani::proof]
fn recall_limit_monotonic() {
    let first: usize = kani::any();
    let second: usize = kani::any();
    let (lower, upper) = if first <= second {
        (first, second)
    } else {
        (second, first)
    };
    assert!(clamp_limit(lower) <= clamp_limit(upper));
}

#[kani::proof]
fn recall_limit_fixed_points() {
    let requested: usize = kani::any();
    let actual = clamp_limit(requested);
    assert_eq!(clamp_limit(actual), actual);
    if (1..=DEFAULT_RECALL_LIMIT).contains(&requested) {
        assert_eq!(actual, requested);
    }
}
