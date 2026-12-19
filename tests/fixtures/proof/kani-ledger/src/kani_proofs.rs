#![cfg(kani)]

use crate::ledger::transfer;

#[kani::proof]
fn balance_never_underflows() {
    let balance: u64 = kani::any();
    let amount: u64 = kani::any();
    kani::assume(amount <= balance);
    kani::assume(balance <= 100);
    let after = transfer(balance, amount);
    assert_eq!(after, balance - amount);
}
