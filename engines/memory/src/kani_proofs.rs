#![cfg(kani)]

use crate::pytime::{civil_from_days, days_from_civil, days_in_month};
use crate::recall::{DEFAULT_RECALL_LIMIT, clamp_limit};

const MIN_YEAR: i64 = -4000;
const MAX_YEAR: i64 = 9999;
const MIN_DAYS: i64 = -2_180_498; // -4000-01-01
const MAX_DAYS: i64 = 2_932_896; // 9999-12-31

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

#[kani::proof]
fn pytime_civil_days_roundtrip() {
    let y: i64 = kani::any();
    let m: i64 = kani::any();
    let d: i64 = kani::any();
    kani::assume((MIN_YEAR..=MAX_YEAR).contains(&y));
    kani::assume((1..=12).contains(&m));
    kani::assume((1..=days_in_month(y, m)).contains(&d));
    let z = days_from_civil(y, m, d);
    assert!((MIN_DAYS..=MAX_DAYS).contains(&z));
    assert_eq!(civil_from_days(z), (y, m, d));
}

#[kani::proof]
fn pytime_days_civil_roundtrip() {
    let z: i64 = kani::any();
    kani::assume((MIN_DAYS..=MAX_DAYS).contains(&z));
    let (y, m, d) = civil_from_days(z);
    assert!((MIN_YEAR..=MAX_YEAR).contains(&y));
    assert!((1..=12).contains(&m));
    assert!((1..=days_in_month(y, m)).contains(&d));
    assert_eq!(days_from_civil(y, m, d), z);
}

#[kani::proof]
fn pytime_civil_days_next_day_step() {
    let y: i64 = kani::any();
    let m: i64 = kani::any();
    let d: i64 = kani::any();
    kani::assume((MIN_YEAR..=MAX_YEAR).contains(&y));
    kani::assume((1..=12).contains(&m));
    let dim = days_in_month(y, m);
    kani::assume((1..=dim).contains(&d));
    kani::assume(!(y == MAX_YEAR && m == 12 && d == 31));
    let (ny, nm, nd) = if d < dim {
        (y, m, d + 1)
    } else if m < 12 {
        (y, m + 1, 1)
    } else {
        (y + 1, 1, 1)
    };
    assert_eq!(days_from_civil(1970, 1, 1), 0);
    assert_eq!(days_from_civil(ny, nm, nd), days_from_civil(y, m, d) + 1);
}
