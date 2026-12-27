import RelayFormal.Pacing

/-!
# Two bounds on one dial: DST-3's pass budget, address ceiling and reserved share

`Pacing.lean` proves a pacer that counts under one key. `DST-3` counts each dial twice: under its pass
and recorded host, and under the numeric address it goes to. This module models that step.

* The pass budget is the pacer of `Pacing.lean` with the key `(pass, host)`. `shared_refines_pacing` says
  that the dials started here are a history that pacer can have, so what holds of each of its histories
  holds here: the spacing, the window and the port bound. What that pacer would admit is another matter,
  since the ceiling can refuse it.
* The ceiling and the reserved share are new, and their theorems are below.

`address` is the address `DST-3` counts under: an IPv6 address that stands for an IPv4 one is already
replaced by the IPv4 address it reaches.
-/

namespace RelayFormal.Pacing

/-- `Params`, `relay.address_cap` and `relay.reserved_dials`. -/
structure Limits extends Params where
  ceiling : Nat
  reserve : Nat

/-- The figures in `bundle/timing.toml`. -/
def specLimits : Limits where
  toParams := specParams
  ceiling := 800
  reserve := 20

/-- A dial by pass `Q` to the host `H` as recorded, which is the address `A`. -/
structure Dial (Q H A : Type) where
  pass : Q
  host : H
  port : Nat
  address : A
deriving DecidableEq

variable {Q H A : Type} [DecidableEq Q] [DecidableEq H] [DecidableEq A]

/-- What the pass budget counts under. -/
def Dial.budget (d : Dial Q H A) : Q × H := (d.pass, d.host)

/-- The dial as `Pacing.lean` sees it, its host being the pair the budget is kept for. -/
def Dial.target (d : Dial Q H A) : Target (Q × H) := ⟨d.budget, d.port⟩

/-- Started dials, newest first. -/
abbrev Dials (Q H A : Type) := List (Nat × Dial Q H A)

/-- `log` is the relay's memory and `hist` the real history, as in `State`. -/
structure Shared (Q H A : Type) where
  clock : Nat
  barrier : Nat
  log : Dials Q H A
  hist : Dials Q H A

/-- Dials to `a`, by any pass and under any name, that `when` selects by their start. -/
def toAddress (a : A) (when : Nat → Bool) (l : Dials Q H A) : Nat :=
  l.countP (fun e => when e.1 && decide (e.2.address = a))

/-- Those of them that pass `q` started, under any name. -/
def byPass (q : Q) (a : A) (when : Nat → Bool) (l : Dials Q H A) : Nat :=
  l.countP (fun e => when e.1 && (decide (e.2.address = a) && decide (e.2.pass = q)))

/-- The pass budget's answer. No other pass's dial is in it. -/
def budgetAllows (L : Limits) (now : Nat) (d : Dial Q H A) (l : Dials Q H A) : Bool :=
  mayDial L.toParams now (times Dial.budget d.budget l)

/-- `DST-3`: a dial starts only if the pass budget allows it and either the address is below its
ceiling or the pass is below its reserved share. -/
def admits (L : Limits) (st : Shared Q H A) (now : Nat) (d : Dial Q H A) : Bool :=
  decide (st.barrier ≤ now) && budgetAllows L now d st.log &&
    (decide (toAddress d.address (live L.window now) st.log < L.ceiling) ||
      decide (byPass d.pass d.address (live L.window now) st.log < L.reserve))

/-- One atomic step. A restart loses all counts, so nothing starts for one window, reserved share
included. -/
def sharedStep (L : Limits) (st : Shared Q H A) (now : Nat) : Op (Dial Q H A) → Shared Q H A
  | .dial d =>
    if admits L st now d = true then
      { st with clock := now, log := (now, d) :: st.log, hist := (now, d) :: st.hist }
    else { st with clock := now }
  | .restart => { clock := now, barrier := now + L.window, log := [], hist := st.hist }
  | .prune => { st with clock := now, log := st.log.filter (fun e => live L.window now e.1) }

/-- States reachable by any interleaving of any passes' attempts, restarts and pruning. -/
inductive SharedReach (L : Limits) : Shared Q H A → Prop where
  | init : SharedReach L ⟨0, 0, [], []⟩
  | step {st} (now : Nat) (op : Op (Dial Q H A)) : SharedReach L st → st.clock ≤ now →
      SharedReach L (sharedStep L st now op)

/-! ## The pass budget -/

omit [DecidableEq A] in
theorem times_target (k : Q × H) (l : Dials Q H A) :
    times Target.host k (l.map (fun e => (e.1, e.2.target))) = times Dial.budget k l := by
  simp [times, List.filter_map, Function.comp_def, Dial.target]

omit [DecidableEq A] in
theorem times_filter (k : Q × H) (l : Dials Q H A) (p : Nat → Bool) :
    times Dial.budget k (l.filter (fun e => p e.1)) = (times Dial.budget k l).filter p := by
  simp only [times, List.filter_map, List.filter_filter]
  congr 1
  apply List.filter_congr
  intro e _
  simp [Bool.and_comm]

/-- **The pass budget is `Pacing.lean`'s pacer with the key `(pass, host)`.** Whatever other passes do,
the real dials are ones that pacer can have admitted, so its bounds on a history hold of them. The
converse fails: the ceiling refuses dials that pacer would admit. -/
theorem shared_refines_pacing (L : Limits) (st : Shared Q H A) (h : SharedReach L st) :
    ∃ s : State (Target (Q × H)) (Q × H), Reach L.toParams Target.host s ∧
      s.hist = st.hist.map (fun e => (e.1, e.2.target)) := by
  suffices ∃ s : State (Target (Q × H)) (Q × H), Reach L.toParams Target.host s ∧
      s.hist = st.hist.map (fun e => (e.1, e.2.target)) ∧ s.clock ≤ st.clock ∧
      s.barrier = st.barrier ∧ ∀ k, s.log k = times Dial.budget k st.log from
    let ⟨s, h1, h2, _⟩ := this; ⟨s, h1, h2⟩
  induction h with
  | init => exact ⟨init, .init, rfl, Nat.le_refl _, rfl, fun _ => rfl⟩
  | @step st now op _ hc ih =>
    obtain ⟨s, hr, hh, hk, hb, hl⟩ := ih
    have hn := Nat.le_trans hk hc
    cases op with
    | restart => exact ⟨_, .step now .restart hr hn, hh, Nat.le_refl _, rfl, fun _ => rfl⟩
    | prune =>
      refine ⟨_, .step now .prune hr hn, hh, Nat.le_refl _, hb, fun k => ?_⟩
      simp only [step, sharedStep, hl, times_filter]
    | dial d =>
      simp only [sharedStep]
      split
      · next ok =>
        simp only [admits, Bool.and_eq_true, decide_eq_true_eq, budgetAllows] at ok
        have go : s.barrier ≤ now ∧ mayDial L.toParams now (s.log d.target.host) = true := by
          rw [hb, hl]; exact ok.1
        refine ⟨_, .step now (.dial d.target) hr hn, ?_, ?_, ?_, fun k => ?_⟩
        · simp only [step, ite_eq_left go, hh, List.map_cons]
        · simp only [step, ite_eq_left go]; exact Nat.le_refl _
        · simp only [step, ite_eq_left go]; exact hb
        · simp only [step, hl]
          rw [ite_eq_left (by rw [← hl]; exact go), times_cons]
          rfl
      · exact ⟨s, hr, hh, hn, hb, hl⟩

/-- Each pass keeps `relay.min_spacing` between its dials to one recorded host, on all ports. -/
theorem pass_host_spacing (L : Limits) (st : Shared Q H A) (h : SharedReach L st) (q : Q) (host : H) :
    (times Dial.budget (q, host) st.hist).Pairwise (fun newer older => older + L.spacing ≤ newer) := by
  obtain ⟨s, hr, hh⟩ := shared_refines_pacing L st h
  have := paced_spacing L.toParams Target.host s hr (q, host)
  rwa [hh, times_target] at this

/-- Each pass starts at most `relay.window_cap` dials to one recorded host in every window. -/
theorem pass_host_window (L : Limits) (st : Shared Q H A) (h : SharedReach L st) (q : Q) (host : H)
    (x : Nat) : within x (x + L.window) (times Dial.budget (q, host) st.hist) ≤ L.cap := by
  obtain ⟨s, hr, hh⟩ := shared_refines_pacing L st h
  have := paced_window L.toParams Target.host s hr (q, host) x
  rwa [hh, times_target] at this

/-- `port_sweep_bound` for one pass and one recorded host. -/
theorem pass_port_sweep_bound (L : Limits) (st : Shared Q H A) (h : SharedReach L st) (q : Q) (host : H)
    (x m : Nat) (ports : List Nat) (nodup : ports.Nodup)
    (swept : ∀ p ∈ ports, ∃ e ∈ st.hist, e.2.pass = q ∧ e.2.host = host ∧ e.2.port = p ∧
      x ≤ e.1 ∧ e.1 < x + m * L.window) : ports.length ≤ m * L.cap := by
  obtain ⟨s, hr, hh⟩ := shared_refines_pacing L st h
  refine port_sweep_bound L.toParams s hr (q, host) x m ports nodup fun p hp => ?_
  obtain ⟨e, he, rfl, rfl, rfl, hx⟩ := swept p hp
  exact ⟨e.1, hh ▸ List.mem_map.mpr ⟨e, he, rfl⟩, hx⟩

/-! ## The relay's memory is the real history -/

structure SharedInv (L : Limits) (st : Shared Q H A) : Prop where
  past : ∀ e ∈ st.hist, e.1 ≤ st.clock
  agree : ∀ now, st.clock ≤ now → st.barrier ≤ now →
    st.hist.filter (fun e => live L.window now e.1) = st.log.filter (fun e => live L.window now e.1)

theorem shared_inv (L : Limits) (st : Shared Q H A) (h : SharedReach L st) : SharedInv L st := by
  induction h with
  | init => exact ⟨by simp, by simp⟩
  | @step st now op _ hc ih =>
    have old : ∀ e ∈ st.hist, e.1 ≤ now := fun e he => Nat.le_trans (ih.past e he) hc
    cases op with
    | restart =>
      refine ⟨old, fun now' _ hb => ?_⟩
      simp only [sharedStep] at hb ⊢
      rw [List.filter_nil, List.filter_eq_nil_iff]
      intro e he
      have := old e he
      simp only [live, decide_eq_true_eq]
      omega
    | prune =>
      refine ⟨old, fun now' hn hb => ?_⟩
      simp only [sharedStep] at hn hb ⊢
      rw [ih.agree now' (Nat.le_trans hc hn) hb, List.filter_filter]
      apply List.filter_congr
      intro e _
      simp only [live]
      by_cases h : now' < e.1 + L.window
      · have : now < e.1 + L.window := by omega
        simp [h, this]
      · simp [h]
    | dial d =>
      simp only [sharedStep]
      split
      · refine ⟨fun e he => ?_, fun now' hn hb => ?_⟩
        · rcases List.mem_cons.mp he with rfl | he
          · exact Nat.le_refl _
          · exact old e he
        · simp only [List.filter_cons, ih.agree now' (Nat.le_trans hc hn) hb]
      · exact ⟨old, fun now' hn hb => ih.agree now' (Nat.le_trans hc hn) hb⟩

/-- A count over the current window reads the same from memory and from the real history. -/
theorem count_agrees (L : Limits) (st : Shared Q H A) (h : SharedReach L st) (now : Nat)
    (hc : st.clock ≤ now) (hb : st.barrier ≤ now) (p : Nat × Dial Q H A → Bool) :
    st.log.countP (fun e => live L.window now e.1 && p e) =
      st.hist.countP (fun e => live L.window now e.1 && p e) := by
  have hf : ∀ l : Dials Q H A, l.countP (fun e => live L.window now e.1 && p e) =
      (l.filter (fun e => live L.window now e.1)).countP p := by
    intro l
    rw [List.countP_filter]
    congr 1
    funext e
    exact Bool.and_comm _ _
  rw [hf, hf, (shared_inv L st h).agree now hc hb]

/-- The pass budget's answer, too, is the one the pass's real dials give. -/
theorem budget_agrees (L : Limits) (st : Shared Q H A) (h : SharedReach L st) (now : Nat)
    (hc : st.clock ≤ now) (hb : st.barrier ≤ now) (d : Dial Q H A) :
    budgetAllows L now d st.log = budgetAllows L now d st.hist := by
  have key : ∀ l : List Nat, mayDial L.toParams now l =
      mayDial L.toParams now (l.filter (live L.window now)) := by
    intro l
    have hs := L.spacing_le
    simp only [mayDial, List.countP_filter, Bool.and_self, List.all_filter]
    congr 1
    rw [Bool.eq_iff_iff]
    simp only [List.all_eq_true, live, decide_eq_true_eq, Bool.or_eq_true, Bool.not_eq_true',
      decide_eq_false_iff_not]
    constructor
    · intro a s m
      exact Or.inr (a s m)
    · intro a s m
      rcases a s m with a | a <;> omega
  simp only [budgetAllows]
  rw [key, key (times _ _ st.hist), ← times_filter, ← times_filter, (shared_inv L st h).agree now hc hb]

/-! ## The reserved share -/

/-- **No pass is refused its reserved share by the ceiling, whatever others did.** Outside the wait after
a restart, a pass that has started fewer than `relay.reserved_dials` dials to an address in the current
window gets the answer of its own pass budget, computed from its own real dials and nothing else. -/
theorem reserve_is_kept (L : Limits) (st : Shared Q H A) (h : SharedReach L st) (now : Nat)
    (hc : st.clock ≤ now) (hb : st.barrier ≤ now) (d : Dial Q H A)
    (few : byPass d.pass d.address (live L.window now) st.hist < L.reserve) :
    admits L st now d = budgetAllows L now d st.hist := by
  have := count_agrees L st h now hc hb (fun e => decide (e.2.address = d.address) &&
    decide (e.2.pass = d.pass))
  simp only [byPass] at few
  rw [← this] at few
  simp [admits, byPass, hb, few, budget_agrees L st h now hc hb d]

/-- The start `s` of a dial lies in the window that begins at `x`. -/
def inWindow (W x s : Nat) : Bool := decide (x ≤ s ∧ s < x + W)

theorem sum_le_sum {α : Type} (l : List α) (f g : α → Nat) (h : ∀ q, f q ≤ g q) :
    (l.map f).sum ≤ (l.map g).sum := by
  induction l with
  | nil => simp
  | cons q l ih =>
    have := h q
    simp only [List.map_cons, List.sum_cons]
    omega

theorem sum_lt_of_mem {α : Type} (l : List α) (a : α) (mem : a ∈ l) (f g : α → Nat)
    (h : ∀ q, f q ≤ g q) (lt : f a < g a) : (l.map f).sum < (l.map g).sum := by
  induction l with
  | nil => cases mem
  | cons q l ih =>
    have rest := sum_le_sum l f g h
    have := h q
    simp only [List.map_cons, List.sum_cons]
    rcases List.mem_cons.mp mem with rfl | mem
    · omega
    · have := ih mem
      omega

/-- In every window an address receives at most `relay.address_cap` dials and, for each pass that
dialed it, that pass's dials up to `relay.reserved_dials`. -/
theorem address_window_by_pass (L : Limits) (st : Shared Q H A) (h : SharedReach L st) (a : A) (x : Nat)
    (passes : List Q) (all : ∀ e ∈ st.hist, inWindow L.window x e.1 = true → e.2.address = a →
      e.2.pass ∈ passes) :
    toAddress a (inWindow L.window x) st.hist ≤ L.ceiling +
      (passes.map (fun q => min L.reserve (byPass q a (inWindow L.window x) st.hist))).sum := by
  induction h with
  | init => simp [toAddress]
  | @step st now op hr hc ih =>
    cases op with
    | restart => exact ih all
    | prune => exact ih all
    | dial d =>
      simp only [sharedStep] at all ⊢
      split
      · next ok =>
        rw [ite_eq_left ok] at all
        have ih := ih (fun e he => all e (List.mem_cons_of_mem _ he))
        show toAddress a (inWindow L.window x) ((now, d) :: st.hist) ≤ L.ceiling + (passes.map (fun q =>
          min L.reserve (byPass q a (inWindow L.window x) ((now, d) :: st.hist)))).sum
        have grow : ∀ q, byPass q a (inWindow L.window x) st.hist ≤
            byPass q a (inWindow L.window x) ((now, d) :: st.hist) := by
          intro q
          simp only [byPass, List.countP_cons]
          omega
        by_cases hit : inWindow L.window x now = true ∧ d.address = a
        · obtain ⟨hw, rfl⟩ := hit
          have mem := all (now, d) List.mem_cons_self hw rfl
          simp only [admits, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at ok
          obtain ⟨⟨hb, _⟩, ok⟩ := ok
          have older : ∀ p : Nat × Dial Q H A → Bool,
              st.hist.countP (fun e => inWindow L.window x e.1 && p e) ≤
                st.log.countP (fun e => live L.window now e.1 && p e) := by
            intro p
            rw [count_agrees L st hr now hc hb]
            apply countP_mono_imp
            intro e _ he
            simp only [inWindow, live, Bool.and_eq_true, decide_eq_true_eq] at hw he ⊢
            exact ⟨by omega, he.2⟩
          have one : toAddress d.address (inWindow L.window x) ((now, d) :: st.hist) =
              toAddress d.address (inWindow L.window x) st.hist + 1 := by
            simp [toAddress, hw]
          rw [one]
          rcases ok with below | few
          · have := older (fun e => decide (e.2.address = d.address))
            simp only [toAddress] at below ⊢
            omega
          · have few := Nat.lt_of_le_of_lt (older (fun e => decide (e.2.address = d.address) &&
              decide (e.2.pass = d.pass))) few
            have own : byPass d.pass d.address (inWindow L.window x) ((now, d) :: st.hist) =
                byPass d.pass d.address (inWindow L.window x) st.hist + 1 := by
              simp [byPass, hw]
            have := sum_lt_of_mem passes d.pass mem
              (fun q => min L.reserve (byPass q d.address (inWindow L.window x) st.hist))
              (fun q => min L.reserve (byPass q d.address (inWindow L.window x) ((now, d) :: st.hist)))
              (fun q => by have := grow q; omega)
              (by simp only [own]; simp only [byPass] at few ⊢; omega)
            omega
        · have same : toAddress a (inWindow L.window x) ((now, d) :: st.hist) =
              toAddress a (inWindow L.window x) st.hist := by
            simp only [toAddress, List.countP_cons, Bool.and_eq_true, decide_eq_true_eq, ite_eq_right hit,
              Nat.add_zero]
          rw [same]
          have := sum_le_sum passes
            (fun q => min L.reserve (byPass q a (inWindow L.window x) st.hist))
            (fun q => min L.reserve (byPass q a (inWindow L.window x) ((now, d) :: st.hist)))
            (fun q => by have := grow q; omega)
          omega
      · next no =>
        rw [ite_eq_right no] at all
        exact ih all

/-- **The bound on an address.** In every window, over all passes and names and across restarts, an
address receives at most `address_cap + passes * reserved_dials` dials, `passes` being those that dialed
it in that window. -/
theorem address_window (L : Limits) (st : Shared Q H A) (h : SharedReach L st) (a : A) (x : Nat)
    (passes : List Q) (all : ∀ e ∈ st.hist, inWindow L.window x e.1 = true → e.2.address = a →
      e.2.pass ∈ passes) :
    toAddress a (inWindow L.window x) st.hist ≤ L.ceiling + passes.length * L.reserve := by
  have h1 := address_window_by_pass L st h a x passes all
  have h2 : ∀ l : List Q, (l.map (fun q => min L.reserve
      (byPass q a (inWindow L.window x) st.hist))).sum ≤ l.length * L.reserve := by
    intro l
    induction l with
    | nil => simp
    | cons q l ih =>
      simp only [List.map_cons, List.sum_cons, List.length_cons, Nat.succ_mul]
      omega
  have := h2 passes
  omega

/-- The passes that dialed `a` in the window that begins at `x`, each once. -/
def dialers (L : Limits) (a : A) (x : Nat) (l : Dials Q H A) : List Q :=
  ((l.filter (fun e => inWindow L.window x e.1 && decide (e.2.address = a))).map (·.2.pass)).eraseDups

theorem nodup_eraseDups : ∀ l : List Q, l.eraseDups.Nodup
  | [] => by simp
  | q :: l => by
    rw [List.eraseDups_cons, List.nodup_cons]
    exact ⟨by simp [List.mem_eraseDups], nodup_eraseDups _⟩
termination_by l => l.length
decreasing_by
  simp only [List.length_cons]
  exact Nat.lt_succ_of_le (List.length_filter_le _ _)

omit [DecidableEq H] in
theorem dialers_nodup (L : Limits) (a : A) (x : Nat) (l : Dials Q H A) : (dialers L a x l).Nodup :=
  nodup_eraseDups _

/-- `address_window` with the passes counted: those that dialed the address in that window, each once. -/
theorem address_window_dialers (L : Limits) (st : Shared Q H A) (h : SharedReach L st) (a : A) (x : Nat) :
    toAddress a (inWindow L.window x) st.hist ≤
      L.ceiling + (dialers L a x st.hist).length * L.reserve := by
  refine address_window L st h a x _ fun e he hw ha => ?_
  simp only [dialers, List.mem_eraseDups, List.mem_map, List.mem_filter, Bool.and_eq_true,
    decide_eq_true_eq]
  exact ⟨e, ⟨he, hw, ha⟩, rfl⟩

/-! ## Why the reserved share is needed -/

/-- Pass 0 dials address 0 through four recorded names, each once a second for `n` seconds. Newest
first, as in `hist`. -/
def fourNames : Nat → Dials Nat Nat Nat
  | 0 => []
  | n + 1 => (n, ⟨0, 3, 22, 0⟩) :: (n, ⟨0, 2, 22, 0⟩) :: (n, ⟨0, 1, 22, 0⟩) :: (n, ⟨0, 0, 22, 0⟩) ::
      fourNames n

theorem fourNames_length : ∀ n, (fourNames n).length = 4 * n
  | 0 => rfl
  | n + 1 => by simp only [fourNames, List.length_cons, fourNames_length n]; omega

theorem fourNames_mem : ∀ n, ∀ e ∈ fourNames n, e.1 < n ∧ e.2.pass = 0 ∧ e.2.address = 0
  | 0 => by simp [fourNames]
  | n + 1 => by
    intro e he
    simp only [fourNames, List.mem_cons] at he
    rcases he with rfl | rfl | rfl | rfl | he
    iterate 4 exact ⟨Nat.lt_succ_self n, rfl, rfl⟩
    have := fourNames_mem n e he
    exact ⟨by omega, this.2⟩

theorem fourNames_budget (name : Nat) : ∀ n, (times Dial.budget (0, name) (fourNames n)).length ≤ n ∧
    ∀ s ∈ times Dial.budget (0, name) (fourNames n), s < n := by
  intro n
  constructor
  · induction n with
    | zero => simp [fourNames, times]
    | succ n ih =>
      simp only [fourNames, times_cons, Dial.budget, Prod.mk.injEq, true_and]
      repeat' split
      all_goals (try simp only [List.length_cons]); omega
  · intro s hs
    simp only [times, List.mem_map, List.mem_filter] at hs
    obtain ⟨e, ⟨he, _⟩, rfl⟩ := hs
    exact (fourNames_mem n e he).1

/-- A dial starts if its budget has room and fewer dials than the ceiling were ever started. -/
theorem start_admitted (L : Limits) (hs : L.spacing ≤ 1) (c now : Nat) (l : Dials Q H A)
    (d : Dial Q H A) (h : SharedReach L ⟨c, 0, l, l⟩) (hc : c ≤ now)
    (own : ∀ s ∈ times Dial.budget d.budget l, s < now)
    (room : (times Dial.budget d.budget l).length < L.cap) (below : l.length < L.ceiling) :
    SharedReach L ⟨now, 0, (now, d) :: l, (now, d) :: l⟩ := by
  have ok : admits L ⟨c, 0, l, l⟩ now d = true := by
    simp only [admits, budgetAllows, mayDial, toAddress, Bool.and_eq_true, Bool.or_eq_true,
      List.all_eq_true, decide_eq_true_eq]
    refine ⟨⟨Nat.zero_le _, fun s h => ?_, Nat.lt_of_le_of_lt List.countP_le_length room⟩,
      Or.inl (decide_eq_true (Nat.lt_of_le_of_lt List.countP_le_length below))⟩
    have := own s h
    omega
  have := h.step now (.dial d) hc
  simpa only [sharedStep, ite_eq_left ok] using this

/-- One pass may start all of those dials, for as long as its budget and the ceiling have room. -/
theorem four_names_run (L : Limits) (hs : L.spacing ≤ 1) : ∀ n, n ≤ L.cap → 4 * n ≤ L.ceiling →
    ∃ c, c ≤ n ∧ SharedReach L ⟨c, 0, fourNames n, fourNames n⟩
  | 0, _, _ => ⟨0, Nat.le_refl _, .init⟩
  | n + 1, hn, hc => by
    obtain ⟨c, hcn, h⟩ := four_names_run L hs n (by omega) (by omega)
    have len := fourNames_length n
    have b0 := fourNames_budget 0 n
    have b1 := fourNames_budget 1 n
    have b2 := fourNames_budget 2 n
    have b3 := fourNames_budget 3 n
    have h0 := start_admitted L hs c n _ ⟨0, 0, 22, 0⟩ h hcn b0.2 (Nat.lt_of_le_of_lt b0.1 hn) (by omega)
    have h1 := start_admitted L hs n n _ ⟨0, 1, 22, 0⟩ h0 (Nat.le_refl _)
      (by simpa [times_cons, Dial.budget] using b1.2)
      (by simpa [times_cons, Dial.budget] using Nat.lt_of_le_of_lt b1.1 hn)
      (by simp only [List.length_cons]; omega)
    have h2 := start_admitted L hs n n _ ⟨0, 2, 22, 0⟩ h1 (Nat.le_refl _)
      (by simpa [times_cons, Dial.budget] using b2.2)
      (by simpa [times_cons, Dial.budget] using Nat.lt_of_le_of_lt b2.1 hn)
      (by simp only [List.length_cons]; omega)
    have h3 := start_admitted L hs n n _ ⟨0, 3, 22, 0⟩ h2 (Nat.le_refl _)
      (by simpa [times_cons, Dial.budget] using b3.2)
      (by simpa [times_cons, Dial.budget] using Nat.lt_of_le_of_lt b3.1 hn)
      (by simp only [List.length_cons]; omega)
    exact ⟨n, Nat.le_succ n, h3⟩

/-- What the ceiling and another pass see of that run while all of it is in the window. -/
theorem fourNames_seen (W now : Nat) (hw : now < W) (n : Nat) (first : Dial Nat Nat Nat)
    (other : first.pass = 1) :
    toAddress 0 (live W now) (fourNames n) = 4 * n ∧
      byPass first.pass first.address (live W now) (fourNames n) = 0 ∧
      times Dial.budget first.budget (fourNames n) = [] := by
  refine ⟨?_, ?_, ?_⟩
  · rw [← fourNames_length n]
    simp only [toAddress, List.countP_eq_length, live, Bool.and_eq_true, decide_eq_true_eq]
    exact fun e he => ⟨by omega, (fourNames_mem n e he).2.2⟩
  · simp only [byPass, List.countP_eq_zero, Bool.and_eq_true, decide_eq_true_eq]
    intro e he h
    have := (fourNames_mem n e he).2.1
    omega
  · simp only [times, List.map_eq_nil_iff, List.filter_eq_nil_iff, decide_eq_true_eq, Dial.budget,
      Prod.mk.injEq]
    intro e he h
    have := (fourNames_mem n e he).2.1
    omega

/-- **A ceiling alone lets one pass shut another out.** Take figures under which four full budgets fill
the ceiling. One pass that keeps its own budget on four names for one address fills it. Without a
reserved share, a pass that never dialed is then refused its first dial, which its own budget allows.
With one, the same run is possible and that dial starts. -/
theorem ceiling_without_reserve_locks_out (L : Limits) (hs : L.spacing ≤ 1) (cap_pos : 0 < L.cap)
    (fits : L.cap < L.window) (full : 4 * L.cap = L.ceiling) (share : 0 < L.reserve)
    (first : Dial Nat Nat Nat) (other : first.pass = 1) (same : first.address = 0) :
    let without : Limits := { L with reserve := 0 }
    ∃ c c', let st : Shared Nat Nat Nat := ⟨c, 0, fourNames L.cap, fourNames L.cap⟩
      let st' : Shared Nat Nat Nat := ⟨c', 0, fourNames L.cap, fourNames L.cap⟩
      SharedReach without st ∧ c ≤ L.cap ∧ budgetAllows without L.cap first st.hist = true ∧
        admits without st L.cap first = false ∧
      SharedReach L st' ∧ c' ≤ L.cap ∧ admits L st' L.cap first = true := by
  obtain ⟨c, hc, h⟩ := four_names_run { L with reserve := 0 } hs L.cap (Nat.le_refl _) (by simp [full])
  obtain ⟨c', hc', h'⟩ := four_names_run L hs L.cap (Nat.le_refl _) (by omega)
  obtain ⟨s1, s2, s3⟩ := fourNames_seen L.window L.cap fits L.cap first other
  refine ⟨c, c', h, hc, ?_, ?_, h', hc', ?_⟩
  · simp [budgetAllows, s3, mayDial, cap_pos]
  · simp [admits, same, s1, full]
  · simp [admits, budgetAllows, s2, s3, mayDial, cap_pos, share]

/-- With the published figures and no reserved share, one pass's 800 dials in 200 seconds refuse another
pass its first. -/
theorem published_ceiling_needs_the_reserve :
    let without : Limits := { specLimits with reserve := 0 }
    let first : Dial Nat Nat Nat := ⟨1, 9, 22, 0⟩
    ∃ st : Shared Nat Nat Nat, SharedReach without st ∧ st.clock ≤ 200 ∧ st.hist.length = 800 ∧
      (∀ e ∈ st.hist, e.2.pass = 0) ∧ budgetAllows without 200 first st.hist = true ∧
      admits without st 200 first = false := by
  obtain ⟨c, _, h, hc, own, no, _⟩ := ceiling_without_reserve_locks_out specLimits (by decide)
    (by decide) (by decide) (by decide) (by decide) ⟨1, 9, 22, 0⟩ rfl rfl
  exact ⟨_, h, hc, fourNames_length 200, fun e he => (fourNames_mem 200 e he).2.1, own, no⟩

end RelayFormal.Pacing
