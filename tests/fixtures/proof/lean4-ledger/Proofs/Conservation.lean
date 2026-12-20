import Specs.Ledger

namespace Ledger

theorem transfer_preserves_total (s : State) (amount : Nat) :
    total (transfer s amount) = total s := by
  unfold transfer total
  by_cases h : amount <= s.sender
  · simp [h]
    omega
  · simp [h]

end Ledger
