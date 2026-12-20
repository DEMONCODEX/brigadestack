namespace Ledger

structure State where
  sender : Nat
  receiver : Nat
  deriving DecidableEq

def total (s : State) : Nat :=
  s.sender + s.receiver

def transfer (s : State) (amount : Nat) : State :=
  if amount <= s.sender then
    { sender := s.sender - amount, receiver := s.receiver + amount }
  else
    s

end Ledger
