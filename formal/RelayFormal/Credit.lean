/-!
# Reference model for metered credit (NOT in the specification)

The set sells time: a pass has an expiry, a host list and a dial pace (`PAS-3`). It has no balance,
no metering and no top-up, as `PAS-8` now says (finding A-10); whether to add a quota is `F7`. What
the set does promise about unpaid traffic is proved in `Session.lean`
(`v2_no_effect_without_live_pass`).

This module is a design an operator or a later revision could adopt: prepaid balance, prices per
byte, frame, second and dial, any number of streams on one account, idempotent top-ups, and every
stream closed when a charge is refused. Amounts are integers of either sign so that non-negativity is a theorem about the
guards and not a property of the number type.
-/

namespace RelayFormal.Credit

/-- Prices. Nothing assumes they are non-negative; the charge guard has to cope. -/
structure Tariff where
  perByte : Int
  perFrame : Int
  perSecond : Int
  perDial : Int

/-- Billable work. -/
inductive Work where
  | frame (bytes : Nat)
  | time (seconds : Nat)
  | dial

def Tariff.cost (t : Tariff) : Work → Int
  | .frame n => t.perFrame + t.perByte * n
  | .time s => t.perSecond * s
  | .dial => t.perDial

structure Account where
  balance : Int
  paid : Int
  consumed : Int
  /-- Open streams. -/
  streams : List Nat
  /-- Invoices already credited. -/
  settled : List Nat
  /-- Every debit: stream and amount. -/
  ledger : List (Nat × Int)
  /-- Every frame forwarded: stream and size. -/
  frames : List (Nat × Nat)

def Account.empty : Account := ⟨0, 0, 0, [], [], [], []⟩

inductive Op where
  | settle (invoice : Nat) (amount : Int)
  | openStream (s : Nat)
  | work (s : Nat) (w : Work)
  | closeStream (s : Nat)

/-- A charge is accepted only if it is non-negative and covered. -/
def chargeable (balance cost : Int) : Bool := decide (0 ≤ cost) && decide (cost ≤ balance)

/-- One atomic operation. An uncovered charge forwards nothing and closes every stream. -/
def step (t : Tariff) (a : Account) : Op → Account
  | .settle i amt =>
    if i ∈ a.settled ∨ amt < 0 then a
    else { a with balance := a.balance + amt, paid := a.paid + amt, settled := i :: a.settled }
  | .openStream s => if 0 < a.balance ∧ s ∉ a.streams then { a with streams := s :: a.streams } else a
  | .closeStream s => { a with streams := a.streams.filter (· != s) }
  | .work s w =>
    if s ∈ a.streams then
      if chargeable a.balance (t.cost w) then
        { a with
          balance := a.balance - t.cost w
          consumed := a.consumed + t.cost w
          ledger := (s, t.cost w) :: a.ledger
          frames := match w with
            | .frame n => (s, n) :: a.frames
            | _ => a.frames }
      else { a with streams := [] }
    else a

/-- Any interleaving of any number of streams, top-ups and closes. -/
def run (t : Tariff) (ops : List Op) : Account := ops.foldl (step t) .empty

def ledgerSum : List (Nat × Int) → Int
  | [] => 0
  | (_, c) :: r => c + ledgerSum r

def frameCost (t : Tariff) : List (Nat × Nat) → Int
  | [] => 0
  | (_, n) :: r => t.cost (.frame n) + frameCost t r

structure Inv (t : Tariff) (a : Account) : Prop where
  nonneg : 0 ≤ a.balance
  consumed_nonneg : 0 ≤ a.consumed
  conserved : a.paid = a.balance + a.consumed
  itemized : a.consumed = ledgerSum a.ledger
  covered : frameCost t a.frames ≤ a.consumed

theorem inv_step (t : Tariff) (a : Account) (h : Inv t a) (op : Op) : Inv t (step t a op) := by
  obtain ⟨h1, h2, h3, h4, h5⟩ := h
  cases op with
  | settle i amt =>
    simp only [step]
    split
    · exact ⟨h1, h2, h3, h4, h5⟩
    · next hn =>
      have : ¬ amt < 0 := fun e => hn (.inr e)
      exact ⟨by simp only; omega, h2, by simp only; omega, h4, h5⟩
  | openStream s =>
    simp only [step]
    split <;> exact ⟨h1, h2, h3, h4, h5⟩
  | closeStream s => exact ⟨h1, h2, h3, h4, h5⟩
  | work s w =>
    simp only [step]
    split
    · split
      · next hc =>
        simp only [chargeable, Bool.and_eq_true, decide_eq_true_eq] at hc
        obtain ⟨c1, c2⟩ := hc
        refine ⟨by simp only; omega, by simp only; omega, by simp only; omega, ?_, ?_⟩
        · simp only [ledgerSum]; omega
        · cases w <;> simp only [frameCost] <;> omega
      · exact ⟨h1, h2, h3, h4, h5⟩
    · exact ⟨h1, h2, h3, h4, h5⟩

theorem run_inv (t : Tariff) (ops : List Op) : Inv t (run t ops) := by
  have : ∀ (l : List Op) (a : Account), Inv t a → Inv t (l.foldl (step t) a) := by
    intro l
    induction l with
    | nil => exact fun _ h => h
    | cons o l ih => exact fun a h => ih _ (inv_step t a h o)
  exact this ops .empty ⟨by decide, by decide, by decide, rfl, Int.le_refl 0⟩

/-! ## The four properties -/

/-- **Non-negativity**, for every tariff (negative prices included) and every interleaving. -/
theorem balance_never_negative (t : Tariff) (ops : List Op) : 0 ≤ (run t ops).balance :=
  (run_inv t ops).nonneg

/-- **Conservation**: everything paid is either still there or itemized in the ledger. -/
theorem paid_eq_balance_plus_consumed (t : Tariff) (ops : List Op) :
    (run t ops).paid = (run t ops).balance + (run t ops).consumed ∧
      (run t ops).consumed = ledgerSum (run t ops).ledger :=
  ⟨(run_inv t ops).conserved, (run_inv t ops).itemized⟩

/-- **No unpaid forwarding**: the full price of every frame ever forwarded, over all streams, was
covered by money received. -/
theorem forwarded_frames_fully_paid (t : Tariff) (ops : List Op) :
    frameCost t (run t ops).frames ≤ (run t ops).paid := by
  have h := run_inv t ops
  have := h.covered
  have := h.conserved
  have := h.nonneg
  omega

/-- At balance zero, work with a positive price forwards nothing and closes every stream. -/
theorem zero_balance_forwards_nothing (t : Tariff) (a : Account) (zero : a.balance = 0) (s : Nat)
    (w : Work) (price : 0 < t.cost w) (is_open : s ∈ a.streams) :
    (step t a (.work s w)).frames = a.frames ∧ (step t a (.work s w)).streams = [] := by
  have : chargeable a.balance (t.cost w) = false := by
    simp only [chargeable, Bool.and_eq_false_iff, decide_eq_false_iff_not]
    omega
  simp [step, is_open, this]

/-- Once exhausted, nothing moves on any stream until one is opened again, and opening needs a
positive balance. -/
theorem exhausted_account_stays_closed (t : Tariff) (a : Account) (closed : a.streams = [])
    (zero : a.balance = 0) (s : Nat) (w : Work) :
    step t a (.work s w) = a ∧ step t a (.openStream s) = a := by
  simp [step, closed, zero]

/-- **Negative costs** are refused rather than credited. -/
theorem negative_cost_refused (t : Tariff) (a : Account) (s : Nat) (w : Work)
    (neg : t.cost w < 0) :
    (step t a (.work s w)).balance = a.balance ∧ (step t a (.work s w)).frames = a.frames := by
  have : chargeable a.balance (t.cost w) = false := by
    simp only [chargeable, Bool.and_eq_false_iff, decide_eq_false_iff_not]
    omega
  simp only [step, this, Bool.false_eq_true, ite_false]
  split <;> exact ⟨rfl, rfl⟩

/-- An invoice observed twice is credited once. -/
theorem settlement_is_idempotent (t : Tariff) (a : Account) (i : Nat) (x y : Int) (hx : 0 ≤ x) :
    step t (step t a (.settle i x)) (.settle i y) = step t a (.settle i x) := by
  by_cases h : i ∈ a.settled
  · simp [step, h]
  · have : ¬ x < 0 := by omega
    simp [step, h, this]

/-! ## Machine integers -/

/-- A multiplication that wraps at 64 bits. -/
def wrappingCost (price bytes : Nat) : Nat := price * bytes % 2 ^ 64

/-- A multiplication that refuses to wrap. -/
def checkedCost (price bytes : Nat) : Option Nat :=
  if price * bytes < 2 ^ 64 then some (price * bytes) else none

/-- Wrapping arithmetic gives traffic away: a real cost of `2^64` charges zero. -/
theorem wrapping_cost_allows_free_traffic :
    ∃ price bytes, 0 < price ∧ 0 < bytes ∧ wrappingCost price bytes = 0 :=
  ⟨2 ^ 32, 2 ^ 32, by decide, by decide, by decide⟩

/-- Checked arithmetic charges the exact cost or refuses. -/
theorem checked_cost_exact (price bytes c : Nat) (h : checkedCost price bytes = some c) :
    c = price * bytes ∧ c < 2 ^ 64 := by
  simp only [checkedCost] at h
  split at h
  · next hl => cases h; exact ⟨rfl, hl⟩
  · cases h

/-- If total payments fit in 64 bits, so do the balance and the consumed counter at every point. -/
theorem counters_fit_when_payments_fit (t : Tariff) (ops : List Op)
    (fits : (run t ops).paid < 2 ^ 64) :
    (run t ops).balance < 2 ^ 64 ∧ (run t ops).consumed < 2 ^ 64 := by
  have h := run_inv t ops
  have := h.conserved
  have := h.nonneg
  have := h.consumed_nonneg
  omega

/-! ## Why the check and the debit must be one step -/

/-- A relay that checks first and debits later. -/
inductive RaceOp where
  | check (cost : Int)
  | debit

/-- State: balance and the costs approved but not yet debited. -/
def raceStep : Int × List Int → RaceOp → Int × List Int
  | (b, q), .check c => if chargeable b c then (b, c :: q) else (b, q)
  | (b, c :: q), .debit => (b - c, q)
  | (b, []), .debit => (b, [])

/-- Two concurrent streams overdraw a balance that covers only one of them. -/
theorem check_then_debit_overdraws :
    ([RaceOp.check 10, .check 10, .debit, .debit].foldl raceStep (10, [])).1 = -10 := by
  decide

/-! ## Non-vacuity -/

/-- Two streams share an account: both forward, the money runs out, everything closes. -/
theorem metered_run_example :
    let t : Tariff := ⟨1, 0, 0, 5⟩
    let a := run t [.settle 1 100, .settle 1 100, .openStream 1, .openStream 2,
      .work 1 .dial, .work 1 (.frame 60), .work 2 (.frame 35), .work 2 (.frame 1)]
    a.balance = 0 ∧ a.paid = 100 ∧ a.consumed = 100 ∧ a.streams = [] ∧
      a.frames = [(2, 35), (1, 60)] := by
  decide

end RelayFormal.Credit
