/-!
# Pacing: DST-3, OPR-5, OPR-10

The pacer is generic in the key it counts under. `DST-3`'s pass budget is this pacer with the pass and
the recorded host as the key; `SharedPacing.lean` adds the ceiling of an address. The other keys show
what goes wrong without either:

* every target sharing a key shares one budget (`paced_*`);
* targets with distinct keys have no common budget at all (`distinct_keys_admit_burst`).

`hist` is ghost state: the real dial history, never consulted by the pacer. `log` is what the relay
holds in memory, and is lost on restart and pruned as `OPR-5` requires.
-/

namespace RelayFormal.Pacing

/-- `relay.min_spacing`, `relay.window`, `relay.window_cap`. -/
structure Params where
  spacing : Nat
  window : Nat
  cap : Nat
  spacing_le : spacing ≤ window

/-- The figures in `bundle/timing.toml`, in seconds. -/
def specParams : Params where
  spacing := 1
  window := 900
  cap := 200
  spacing_le := by decide

/-- Still inside the window that ends at `now`. -/
def live (W now s : Nat) : Bool := decide (now < s + W)

/-- The pacer's decision from the dial times it remembers for one key. -/
def mayDial (P : Params) (now : Nat) (log : List Nat) : Bool :=
  log.all (fun s => decide (s + P.spacing ≤ now)) && decide (log.countP (live P.window now) < P.cap)

structure State (T K : Type) where
  clock : Nat
  /-- No dial starts before this time (conservative refusal after a restart). -/
  barrier : Nat
  log : K → List Nat
  hist : List (Nat × T)

/-- `dial` is an attempted initiation; `restart` loses all in-memory state; `prune` discards
entries whose window has passed. -/
inductive Op (T : Type) where
  | dial (t : T)
  | restart
  | prune

variable {T K : Type} [DecidableEq K]

def step (P : Params) (key : T → K) (st : State T K) (now : Nat) : Op T → State T K
  | .dial t =>
    if st.barrier ≤ now ∧ mayDial P now (st.log (key t)) = true then
      { st with
        clock := now
        log := fun k => if k = key t then now :: st.log k else st.log k
        hist := (now, t) :: st.hist }
    else { st with clock := now }
  | .restart => { clock := now, barrier := now + P.window, log := fun _ => [], hist := st.hist }
  | .prune => { st with clock := now, log := fun k => (st.log k).filter (live P.window now) }

def init : State T K := ⟨0, 0, fun _ => [], []⟩

/-- States reachable by any interleaving of attempts, restarts and pruning on a monotone clock.
Concurrent connections are concurrent `dial` operations: initiation is the serialized step. -/
inductive Reach (P : Params) (key : T → K) : State T K → Prop where
  | init : Reach P key init
  | step {st} (now : Nat) (op : Op T) : Reach P key st → st.clock ≤ now →
      Reach P key (step P key st now op)

/-- Real dial start times charged to key `k`, newest first. -/
def times (key : T → K) (k : K) (hist : List (Nat × T)) : List Nat :=
  (hist.filter (fun d => decide (key d.2 = k))).map (·.1)

/-- Dials in the half-open interval `[x, y)`. -/
def within (x y : Nat) (l : List Nat) : Nat := l.countP (fun s => decide (x ≤ s ∧ s < y))

structure Inv (P : Params) (key : T → K) (st : State T K) : Prop where
  past : ∀ k, ∀ s ∈ times key k st.hist, s ≤ st.clock
  agree : ∀ now, st.clock ≤ now → st.barrier ≤ now → ∀ k,
    (times key k st.hist).filter (live P.window now) = (st.log k).filter (live P.window now)
  spaced : ∀ k, (times key k st.hist).Pairwise (fun newer older => older + P.spacing ≤ newer)
  capped : ∀ k x, within x (x + P.window) (times key k st.hist) ≤ P.cap

theorem countP_mono_imp {α : Type} (p q : α → Bool) (l : List α)
    (h : ∀ a ∈ l, p a = true → q a = true) : l.countP p ≤ l.countP q := by
  induction l with
  | nil => simp
  | cons a l ih =>
    have ih := ih (fun b hb => h b (List.mem_cons_of_mem _ hb))
    have ha := h a List.mem_cons_self
    simp only [List.countP_cons]
    cases hp : p a <;> cases hq : q a <;> simp_all <;> omega

theorem inv_init (P : Params) (key : T → K) : Inv P key (init : State T K) := by
  constructor <;> intros <;> simp_all [init, times, within]

theorem times_cons (key : T → K) (k : K) (now : Nat) (t : T) (hist : List (Nat × T)) :
    times key k ((now, t) :: hist) =
      if k = key t then now :: times key k hist else times key k hist := by
  by_cases h : key t = k
  · subst h; simp [times]
  · have h' : ¬ k = key t := fun e => h e.symm
    simp [times, h, h']

theorem inv_step (P : Params) (key : T → K) (st : State T K) (inv : Inv P key st)
    (now : Nat) (hnow : st.clock ≤ now) (op : Op T) : Inv P key (step P key st now op) := by
  cases op with
  | restart =>
    refine ⟨fun k s hs => Nat.le_trans (inv.past k s hs) hnow, ?_, inv.spaced, inv.capped⟩
    intro now' _ hb k
    simp only [step] at hb ⊢
    rw [List.filter_nil, List.filter_eq_nil_iff]
    intro s hs
    have := inv.past k s hs
    simp only [live, decide_eq_true_eq]
    omega
  | prune =>
    refine ⟨fun k s hs => Nat.le_trans (inv.past k s hs) hnow, ?_, inv.spaced, inv.capped⟩
    intro now' hc hb k
    simp only [step] at hc hb ⊢
    rw [inv.agree now' (Nat.le_trans hnow hc) hb k, List.filter_filter]
    apply List.filter_congr
    intro s _
    simp only [live]
    by_cases h : now' < s + P.window
    · have : now < s + P.window := by omega
      simp [h, this]
    · simp [h]
  | dial t =>
    simp only [step]
    split
    · next hok =>
      obtain ⟨hbar, hmay⟩ := hok
      simp only [mayDial, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at hmay
      obtain ⟨hsp, hcap⟩ := hmay
      have hag := inv.agree now hnow hbar (key t)
      -- every real earlier dial under this key respects the spacing
      have hspaced : ∀ s ∈ times key (key t) st.hist, s + P.spacing ≤ now := by
        intro s hs
        by_cases hl : now < s + P.window
        · have : s ∈ (times key (key t) st.hist).filter (live P.window now) :=
            List.mem_filter.mpr ⟨hs, by simp [live, hl]⟩
          rw [hag] at this
          exact hsp s (List.mem_filter.mp this).1
        · have := P.spacing_le
          omega
      -- the real number of recent dials is the remembered number
      have hrecent : (times key (key t) st.hist).countP (live P.window now) < P.cap := by
        rw [List.countP_eq_length_filter, hag, ← List.countP_eq_length_filter]
        exact hcap
      constructor
      · intro k s hs
        simp only [times_cons] at hs
        split at hs
        · rcases List.mem_cons.mp hs with rfl | hs
          · exact Nat.le_refl _
          · exact Nat.le_trans (inv.past k s hs) hnow
        · exact Nat.le_trans (inv.past k s hs) hnow
      · intro now' hc hb k
        have ih := inv.agree now' (Nat.le_trans hnow hc) hb k
        simp only [times_cons]
        split
        · simp only [List.filter_cons, ih]
        · exact ih
      · intro k
        simp only [times_cons]
        split
        · next hk =>
          subst hk
          exact List.pairwise_cons.mpr ⟨hspaced, inv.spaced _⟩
        · exact inv.spaced k
      · intro k x
        simp only [times_cons]
        split
        · next hk =>
          subst hk
          simp only [within, List.countP_cons]
          split
          · next hx =>
            simp only [decide_eq_true_eq] at hx
            have : (times key (key t) st.hist).countP
                (fun s => decide (x ≤ s ∧ s < x + P.window)) ≤
                (times key (key t) st.hist).countP (live P.window now) := by
              apply countP_mono_imp
              intro s _ hs
              simp only [decide_eq_true_eq, live] at hs ⊢
              omega
            omega
          · exact inv.capped _ x
        · exact inv.capped k x
    · exact ⟨fun k s hs => Nat.le_trans (inv.past k s hs) hnow,
        fun now' hc hb k => inv.agree now' (Nat.le_trans hnow hc) hb k, inv.spaced, inv.capped⟩

theorem reach_inv (P : Params) (key : T → K) (st : State T K) (h : Reach P key st) :
    Inv P key st := by
  induction h with
  | init => exact inv_init P key
  | step now op _ hc ih => exact inv_step P key _ ih now hc op

/-! ## Soundness for any key, including across restarts -/

/-- At least `min_spacing` between any two dials charged to one key, whatever restarts and pruning
happened between them. -/
theorem paced_spacing (P : Params) (key : T → K) (st : State T K) (h : Reach P key st) (k : K) :
    (times key k st.hist).Pairwise (fun newer older => older + P.spacing ≤ newer) :=
  (reach_inv P key st h).spaced k

/-- At most `window_cap` dials charged to one key in **every** interval of length `window`, not
only in aligned ones. Restart refunds nothing. -/
theorem paced_window (P : Params) (key : T → K) (st : State T K) (h : Reach P key st) (k : K)
    (x : Nat) : within x (x + P.window) (times key k st.hist) ≤ P.cap :=
  (reach_inv P key st h).capped k x

theorem countP_split {α : Type} (p q r : α → Bool) (l : List α)
    (h : ∀ a, p a = true → q a = true ∨ r a = true) :
    l.countP p ≤ l.countP q + l.countP r := by
  induction l with
  | nil => simp
  | cons a l ih =>
    have ha := h a
    simp only [List.countP_cons]
    cases hp : p a <;> cases hq : q a <;> cases hr : r a <;> simp_all <;> omega

/-- Over `m` windows at most `m * window_cap` dials. -/
theorem paced_span (P : Params) (key : T → K) (st : State T K) (h : Reach P key st) (k : K)
    (x m : Nat) : within x (x + m * P.window) (times key k st.hist) ≤ m * P.cap := by
  induction m with
  | zero =>
    have : within x (x + 0 * P.window) (times key k st.hist) = 0 := by
      simp only [within, List.countP_eq_zero, decide_eq_true_eq]
      intro s _ hs
      omega
    omega
  | succ m ih =>
    have hw := paced_window P key st h k (x + m * P.window)
    have := countP_split (fun s => decide (x ≤ s ∧ s < x + (m + 1) * P.window))
      (fun s => decide (x ≤ s ∧ s < x + m * P.window))
      (fun s => decide (x + m * P.window ≤ s ∧ s < x + m * P.window + P.window))
      (times key k st.hist) (by
        intro a ha
        simp only [decide_eq_true_eq] at ha ⊢
        rw [Nat.succ_mul] at ha
        omega)
    simp only [within, Nat.succ_mul] at *
    omega

/-! ## The host key: port sweeping buys nothing

`DST-3`: "Dials to different ports of one host MUST share one spacing and one window, so changing the
port never buys another dial." The host type `H` is arbitrary, and `H := Pass × Host` is `DST-3`'s
budget per pass (`shared_refines_pacing`). -/

/-- A dial target as the URL names it. -/
structure Target (H : Type) where
  host : H
  port : Nat
deriving DecidableEq

variable {H : Type} [DecidableEq H]

/-- Host-keyed pacing bounds all dials to a host together, on whatever ports they went to. -/
theorem per_host_pacing_port_uniform (P : Params) (st : State (Target H) H)
    (h : Reach P Target.host st) (host : H) (x : Nat) :
    (st.hist.filter (fun d => decide (d.2.host = host))).countP
      (fun d => decide (x ≤ d.1 ∧ d.1 < x + P.window)) ≤ P.cap := by
  have := paced_window P Target.host st h host x
  simpa [within, times, List.countP_map, Function.comp_def] using this

/-- The pacer's answer for a host does not depend on the port asked for. -/
theorem admission_ignores_port (P : Params) (st : State (Target H) H) (now : Nat) (host : H)
    (p q : Nat) :
    (step P Target.host st now (.dial ⟨host, p⟩)).log =
      (step P Target.host st now (.dial ⟨host, q⟩)).log := by
  simp only [step]
  split <;> rfl

theorem nodup_subset_length {α : Type} [DecidableEq α] :
    ∀ (l m : List α), l.Nodup → (∀ a ∈ l, a ∈ m) → l.length ≤ m.length
  | [], _, _, _ => by simp
  | a :: l, m, hn, hs => by
    have ⟨hal, hl⟩ := List.nodup_cons.mp hn
    have ham := hs a List.mem_cons_self
    have hsub : ∀ b ∈ l, b ∈ m.erase a := by
      intro b hb
      have hne : b ≠ a := fun e => hal (e ▸ hb)
      exact (List.mem_erase_of_ne hne).mpr (hs b (List.mem_cons_of_mem _ hb))
    have := nodup_subset_length l (m.erase a) hl hsub
    have hlen := List.length_erase_of_mem ham
    have : 0 < m.length := List.length_pos_of_mem ham
    simp only [List.length_cons]
    omega

/-- Reaching `n` distinct ports of one host inside `m` windows needs `n ≤ m * window_cap`. -/
theorem port_sweep_bound (P : Params) (st : State (Target H) H) (h : Reach P Target.host st)
    (host : H) (x m : Nat) (ports : List Nat) (nodup : ports.Nodup)
    (swept : ∀ p ∈ ports, ∃ s, (s, (⟨host, p⟩ : Target H)) ∈ st.hist ∧
      x ≤ s ∧ s < x + m * P.window) :
    ports.length ≤ m * P.cap := by
  let hits := st.hist.filter (fun d => decide (d.2.host = host) &&
    decide (x ≤ d.1 ∧ d.1 < x + m * P.window))
  have h1 : ports.length ≤ (hits.map (·.2.port)).length := by
    apply nodup_subset_length _ _ nodup
    intro p hp
    obtain ⟨s, hs, hx⟩ := swept p hp
    exact List.mem_map.mpr ⟨(s, ⟨host, p⟩), List.mem_filter.mpr ⟨hs, by simp [hx]⟩, rfl⟩
  have h2 : hits.length = within x (x + m * P.window) (times Target.host host st.hist) := by
    simp only [hits, within, times, List.countP_map, List.countP_filter]
    rw [← List.countP_eq_length_filter]
    congr 1
    funext d
    simp [Bool.and_comm]
  have h3 := paced_span P Target.host st h host x m
  simp only [List.length_map] at h1
  omega

/-- With the published figures, all 65535 ports of one host cannot be tried inside 327 windows
(294 300 s, about 81.75 hours), no matter how many sockets or restarts are involved. -/
theorem full_port_sweep_exceeds_327_windows (st : State (Target H) H)
    (h : Reach specParams Target.host st) (host : H) (x : Nat) (ports : List Nat)
    (nodup : ports.Nodup) (all : ports.length = 65535) :
    ¬ ∀ p ∈ ports, ∃ s, (s, (⟨host, p⟩ : Target H)) ∈ st.hist ∧ x ≤ s ∧ s < x + 327 * 900 := by
  intro swept
  have := port_sweep_bound specParams st h host x 327 ports nodup swept
  simp only [specParams] at this
  omega

theorem spaced_span (S x : Nat) : ∀ (a : Nat) (l : List Nat),
    (a :: l).Pairwise (fun newer older => older + S ≤ newer) → (∀ s ∈ a :: l, x ≤ s) →
    x + l.length * S ≤ a
  | a, [], _, hx => by simpa using hx a List.mem_cons_self
  | a, b :: l, hp, hx => by
    have ⟨ha, hl⟩ := List.pairwise_cons.mp hp
    have ih := spaced_span S x b l hl (fun s hs => hx s (List.mem_cons_of_mem _ hs))
    have := ha b List.mem_cons_self
    simp only [List.length_cons, Nat.succ_mul]
    omega

/-- The spacing binds a sweep too: `n + 1` distinct ports of one host take more than `n` spacings,
in any interval `[x, y)`. -/
theorem port_sweep_takes_time (P : Params) (st : State (Target H) H) (h : Reach P Target.host st)
    (host : H) (x y n : Nat) (ports : List Nat) (nodup : ports.Nodup) (len : ports.length = n + 1)
    (swept : ∀ p ∈ ports, ∃ s, (s, (⟨host, p⟩ : Target H)) ∈ st.hist ∧ x ≤ s ∧ s < y) :
    x + n * P.spacing < y := by
  let hits := st.hist.filter (fun d => decide (d.2.host = host) && decide (x ≤ d.1 ∧ d.1 < y))
  have h1 : ports.length ≤ (hits.map (·.2.port)).length := by
    apply nodup_subset_length _ _ nodup
    intro p hp
    obtain ⟨s, hs, hx⟩ := swept p hp
    exact List.mem_map.mpr ⟨(s, ⟨host, p⟩), List.mem_filter.mpr ⟨hs, by simp [hx]⟩, rfl⟩
  have h2 : hits.map (·.1) =
      (times Target.host host st.hist).filter (fun s => decide (x ≤ s ∧ s < y)) := by
    simp only [hits, times, List.filter_map, List.filter_filter]
    congr 1
    apply List.filter_congr
    intro d _
    simp [Bool.and_comm]
  have hp := (paced_spacing P Target.host st h host).filter (fun s => decide (x ≤ s ∧ s < y))
  have hm : ∀ s ∈ hits.map (·.1), x ≤ s ∧ s < y := by
    intro s hs
    rw [h2] at hs
    simpa using (List.mem_filter.mp hs).2
  rw [← h2] at hp
  simp only [List.length_map] at h1
  cases hh : hits.map (·.1) with
  | nil =>
    have := congrArg List.length hh
    simp only [List.length_map, List.length_nil] at this
    omega
  | cons a l =>
    rw [hh] at hp hm
    have hs := spaced_span P.spacing x a l hp (fun s hs => (hm s hs).1)
    have hl := congrArg List.length hh
    simp only [List.length_map, List.length_cons] at hl
    have : n * P.spacing ≤ l.length * P.spacing := Nat.mul_le_mul_right _ (by omega)
    have := (hm a List.mem_cons_self).2
    omega

/-- Run a schedule of timed operations. -/
def run (P : Params) (key : T → K) (st : State T K) (ops : List (Nat × Op T)) : State T K :=
  ops.foldl (fun st o => step P key st o.1 o.2) st

/-- The same attempt aimed at port `q`. -/
def Op.onPort (q : Nat) : Op (Target H) → Op (Target H)
  | .dial t => .dial ⟨t.host, q⟩
  | .restart => .restart
  | .prune => .prune

/-- **Changing the port never buys another dial.** Take any schedule of attempts on any ports of any
hosts, restarts included, and aim every attempt at one fixed port instead: the same attempts are
admitted, at the same times, and the pacer ends in the same state. -/
theorem port_choice_is_irrelevant (P : Params) (q : Nat) (ops : List (Nat × Op (Target H))) :
    let swept := run P Target.host init ops
    let onePort := run P Target.host init (ops.map (fun o => (o.1, o.2.onPort q)))
    swept.log = onePort.log ∧ swept.hist.map (fun d => (d.1, d.2.host)) =
      onePort.hist.map (fun d => (d.1, d.2.host)) := by
  suffices gen : ∀ (ops : List (Nat × Op (Target H))) (s s' : State (Target H) H),
      s.clock = s'.clock ∧ s.barrier = s'.barrier ∧ s.log = s'.log ∧
        s.hist.map (fun d => (d.1, d.2.host)) = s'.hist.map (fun d => (d.1, d.2.host)) →
      (run P Target.host s ops).log =
          (run P Target.host s' (ops.map (fun o => (o.1, o.2.onPort q)))).log ∧
        (run P Target.host s ops).hist.map (fun d => (d.1, d.2.host)) =
          (run P Target.host s' (ops.map (fun o => (o.1, o.2.onPort q)))).hist.map
            (fun d => (d.1, d.2.host)) from
    gen ops init init ⟨rfl, rfl, rfl, rfl⟩
  intro ops
  induction ops with
  | nil => intro s s' h; exact ⟨h.2.2.1, h.2.2.2⟩
  | cons o ops ih =>
    intro s s' ⟨hc, hb, hl, hh⟩
    refine ih _ _ ?_
    obtain ⟨now, op⟩ := o
    cases op with
    | restart => exact ⟨rfl, rfl, rfl, hh⟩
    | prune => exact ⟨rfl, hb, by simp only [step, Op.onPort, hl], hh⟩
    | dial t =>
      simp only [step, Op.onPort, hb, hl]
      split
      · exact ⟨rfl, rfl, rfl, by simp [hh]⟩
      · exact ⟨rfl, rfl, rfl, hh⟩

/-- Dialing at the minimum spacing admits a full cap of dials, on whatever ports. -/
theorem sweep_at_spacing_admitted (P : Params) (host : H) (port : Nat → Nat) (n : Nat)
    (hn : n ≤ P.cap) : ∃ st : State (Target H) H, Reach P Target.host st ∧
      st.hist = (List.range n).reverse.map (fun i => (i * P.spacing, ⟨host, port i⟩)) ∧
      st.barrier = 0 ∧ st.clock ≤ n * P.spacing ∧
      st.log host = (List.range n).reverse.map (· * P.spacing) := by
  induction n with
  | zero => exact ⟨init, .init, rfl, rfl, Nat.zero_le _, rfl⟩
  | succ n ih =>
    obtain ⟨st, hr, hh, hb, hc, hl⟩ := ih (by omega)
    have hmay : st.barrier ≤ n * P.spacing ∧ mayDial P (n * P.spacing) (st.log host) = true := by
      refine ⟨by omega, ?_⟩
      simp only [mayDial, hl, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq]
      constructor
      · intro s hs
        obtain ⟨i, hi, rfl⟩ := List.mem_map.mp hs
        have hi : i < n := by simpa using hi
        rw [← Nat.succ_mul]
        exact Nat.mul_le_mul_right _ hi
      · refine Nat.lt_of_le_of_lt List.countP_le_length ?_
        simp only [List.length_map, List.length_reverse, List.length_range]
        exact hn
    have hs : step P Target.host st (n * P.spacing) (.dial ⟨host, port n⟩) =
        { st with
          clock := n * P.spacing
          log := fun k => if k = host then n * P.spacing :: st.log k else st.log k
          hist := (n * P.spacing, ⟨host, port n⟩) :: st.hist } := by
      simp only [step, ite_eq_left hmay]
    refine ⟨step P Target.host st (n * P.spacing) (.dial ⟨host, port n⟩), .step _ _ hr hc,
      ?_, ?_, ?_, ?_⟩
    · simp [hs, hh, List.range_succ]
    · rw [hs]; exact hb
    · rw [hs]; exact Nat.mul_le_mul_right _ (Nat.le_succ n)
    · simp [hs, hl, List.range_succ]

/-- **The bound is exact (finding A-04).** If a full cap at minimum spacing fits in one window, as
it does with the published figures, the most distinct ports of one host that a window can reach is
`window_cap`: that many can be swept, and no reachable history sweeps more. -/
theorem port_sweep_cap_exact (P : Params) (fits : (P.cap - 1) * P.spacing < P.window) (host : H) :
    (∃ st : State (Target H) H, Reach P Target.host st ∧ ∀ p < P.cap, ∃ s,
      (s, (⟨host, p + 1⟩ : Target H)) ∈ st.hist ∧ s < P.window) ∧
    ∀ (st : State (Target H) H), Reach P Target.host st → ∀ (x : Nat) (ports : List Nat),
      ports.Nodup → (∀ p ∈ ports, ∃ s, (s, (⟨host, p⟩ : Target H)) ∈ st.hist ∧ x ≤ s ∧
        s < x + P.window) → ports.length ≤ P.cap := by
  constructor
  · obtain ⟨st, hr, hh, _⟩ := sweep_at_spacing_admitted P host (· + 1) P.cap (Nat.le_refl _)
    refine ⟨st, hr, fun p hp => ⟨p * P.spacing, ?_, ?_⟩⟩
    · rw [hh]
      exact List.mem_map.mpr ⟨p, by simpa using hp, rfl⟩
    · exact Nat.lt_of_le_of_lt (Nat.mul_le_mul_right _ (by omega)) fits
  · intro st hr x ports nodup swept
    have := port_sweep_bound P st hr host x 1 ports nodup (by simpa using swept)
    omega

/-- The published figures: ports 1 to 200 of a host in 15 minutes, and never 201 distinct ports. -/
theorem published_port_sweep_cap (host : H) :
    (∃ st : State (Target H) H, Reach specParams Target.host st ∧ ∀ p < 200, ∃ s,
      (s, (⟨host, p + 1⟩ : Target H)) ∈ st.hist ∧ s < 900) ∧
    ∀ (st : State (Target H) H), Reach specParams Target.host st → ∀ (x : Nat) (ports : List Nat),
      ports.Nodup → (∀ p ∈ ports, ∃ s, (s, (⟨host, p⟩ : Target H)) ∈ st.hist ∧ x ≤ s ∧
        s < x + 900) → ports.length ≤ 200 :=
  port_sweep_cap_exact specParams (by decide) host

/-! ## Other keys: no common bound -/

/-- If a family of targets has pairwise distinct keys, any number of them can be dialed at the same
instant, for every setting of the parameters with a nonzero cap. -/
theorem distinct_keys_admit_burst (P : Params) (key : T → K) (target : Nat → T)
    (distinct : ∀ i j, key (target i) = key (target j) → i = j) (cap_pos : 0 < P.cap) (n : Nat) :
    ∃ st : State T K, Reach P key st ∧ st.hist = (List.range n).reverse.map (fun i => (0, target i))
      ∧ st.clock = 0 ∧ st.barrier = 0 ∧ ∀ i, n ≤ i → st.log (key (target i)) = [] := by
  induction n with
  | zero => exact ⟨init, .init, rfl, rfl, rfl, fun _ _ => rfl⟩
  | succ n ih =>
    obtain ⟨st, hr, hh, hc, hb, hl⟩ := ih
    have hmay : st.barrier ≤ 0 ∧ mayDial P 0 (st.log (key (target n))) = true := by
      rw [hl n (Nat.le_refl n), hb]
      simp [mayDial, cap_pos]
    refine ⟨step P key st 0 (.dial (target n)), .step 0 _ hr (by omega), ?_, ?_, ?_, ?_⟩
    · simp only [step, ite_eq_left hmay, hh, List.range_succ, List.reverse_append, List.reverse_cons,
        List.reverse_nil, List.nil_append, List.cons_append, List.map_cons]
    · simp only [step, ite_eq_left hmay]
    · simp only [step, ite_eq_left hmay]; exact hb
    · intro i hi
      have hne : key (target i) ≠ key (target n) := fun e => by
        have := distinct i n e
        omega
      simp only [step, ite_eq_left hmay, ite_eq_right hne]
      exact hl i (by omega)

/-- Finding A-04, why the rule is needed: `CONTEXT.md` defines a destination as "A host and a port".
Counting per host and port, which `DST-3` now rules out, lets one pass hit any number of ports of
one host in the same instant. -/
theorem port_keyed_pacing_admits_instant_sweep (P : Params) (cap_pos : 0 < P.cap) (host : H)
    (n : Nat) : ∃ st : State (Target H) (Target H), Reach P id st ∧
      st.hist = (List.range n).reverse.map (fun i => (0, ⟨host, i⟩)) := by
  obtain ⟨st, h1, h2, _⟩ := distinct_keys_admit_burst P (id : Target H → Target H)
    (fun i => ⟨host, i⟩) (fun i j h => by simpa using h) cap_pos n
  exact ⟨st, h1, h2⟩

/-- Finding A-05: `n` passes have `n` budgets for one host, so without a ceiling nothing bounds what the
host receives. -/
theorem pass_keyed_pacing_multiplies (P : Params) (cap_pos : 0 < P.cap) (host : H) (n : Nat) :
    ∃ st : State (Nat × H) (Nat × H), Reach P id st ∧
      st.hist = (List.range n).reverse.map (fun i => (0, (i, host))) := by
  obtain ⟨st, h1, h2, _⟩ := distinct_keys_admit_burst P (id : Nat × H → Nat × H)
    (fun i => (i, host)) (fun i j h => by simpa using h) cap_pos n
  exact ⟨st, h1, h2⟩

omit [DecidableEq H] in
/-- Finding A-05: names are keys too. `n` recorded DNS names resolving to one address have `n`
budgets for it when pacing is keyed on the host as written, which is why the ceiling counts addresses. -/
theorem name_keyed_pacing_multiplies (P : Params) (cap_pos : 0 < P.cap) (address : H) (n : Nat) :
    ∃ st : State (Nat × H) Nat, Reach P Prod.fst st ∧
      st.hist = (List.range n).reverse.map (fun name => (0, (name, address))) := by
  obtain ⟨st, h1, h2, _⟩ := distinct_keys_admit_burst P (Prod.fst : Nat × H → Nat)
    (fun i => (i, address)) (fun _ _ h => h) cap_pos n
  exact ⟨st, h1, h2⟩

end RelayFormal.Pacing
