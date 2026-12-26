import RelayFormal.Pacing

/-!
# Aligned windows are not enough (DST-3)

`DST-3` says "at most `relay.window_cap` dials to one destination per `relay.window`" without saying
whether windows slide. `Pacing.lean` proves the sliding reading. This module shows what the other
common implementation, one counter per aligned bucket, lets through.
-/

namespace RelayFormal.Pacing

/-- A pacer that counts per aligned bucket `now / window`. -/
def fixedMayDial (P : Params) (now : Nat) (log : List Nat) : Bool :=
  log.all (fun s => decide (s + P.spacing ≤ now)) &&
    decide (log.countP (fun s => decide (s / P.window = now / P.window)) < P.cap)

/-- One attempt per listed time, keeping the admitted ones, newest first. -/
def fixedRun (P : Params) (log attempts : List Nat) : List Nat :=
  attempts.foldl (fun log now => if fixedMayDial P now log then now :: log else log) log

/-- `n` attempts at `a, a+1, ...` inside one bucket are all admitted if nothing earlier is in that
bucket and `n` is at most the cap. -/
theorem fixedRun_fills_bucket (P : Params) (hs : P.spacing ≤ 1) (a : Nat) (log : List Nat)
    (old : ∀ s ∈ log, s + P.spacing ≤ a ∧ s / P.window ≠ a / P.window) :
    ∀ n, n ≤ P.cap → (∀ i, i < n → (a + i) / P.window = a / P.window) →
      fixedRun P log ((List.range n).map (a + ·)) = ((List.range n).map (a + ·)).reverse ++ log
  | 0, _, _ => rfl
  | n + 1, hn, hb => by
    have ih := fixedRun_fills_bucket P hs a log old n (by omega) (fun i hi => hb i (by omega))
    have hok : fixedMayDial P (a + n) (((List.range n).map (a + ·)).reverse ++ log) = true := by
      simp only [fixedMayDial, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq]
      constructor
      · intro s hm
        rcases List.mem_append.mp hm with h | h
        · obtain ⟨i, hi, rfl⟩ := List.mem_map.mp (List.mem_reverse.mp h)
          have := List.mem_range.mp hi
          omega
        · have := (old s h).1
          omega
      · have h0 : log.countP (fun s => decide (s / P.window = (a + n) / P.window)) = 0 := by
          simp only [List.countP_eq_zero, decide_eq_true_eq]
          intro s h
          rw [hb n (by omega)]
          exact (old s h).2
        have h1 : ((List.range n).map (a + ·)).reverse.countP
            (fun s => decide (s / P.window = (a + n) / P.window)) ≤ n := by
          refine Nat.le_trans List.countP_le_length ?_
          simp
        rw [List.countP_append]
        omega
    simp only [fixedRun] at ih ⊢
    rw [List.range_succ, List.map_append, List.foldl_append, ih]
    simp [hok]

/-- Finding A-06: whenever two caps fit in a window and the spacing is at most one tick, a bucket
pacer starts `2 * window_cap` dials to one key inside a single interval of length `window`. -/
theorem fixed_window_admits_double_cap (P : Params) (hs : P.spacing ≤ 1)
    (fits : 2 * P.cap ≤ P.window) (cap_pos : 0 < P.cap) :
    let x := P.window - P.cap
    within x (x + P.window) (fixedRun P (fixedRun P [] ((List.range P.cap).map (x + ·)))
      ((List.range P.cap).map (P.window + ·))) = 2 * P.cap := by
  intro x
  have hw : 0 < P.window := by omega
  have first := fixedRun_fills_bucket P hs x [] (by simp) P.cap (Nat.le_refl _) (by
    intro i hi
    rw [Nat.div_eq_of_lt (by omega), Nat.div_eq_of_lt (by omega)])
  rw [first, List.append_nil]
  have second := fixedRun_fills_bucket P hs P.window ((List.range P.cap).map (x + ·)).reverse (by
    intro s h
    obtain ⟨i, hi, rfl⟩ := List.mem_map.mp (List.mem_reverse.mp h)
    have := List.mem_range.mp hi
    refine ⟨by omega, ?_⟩
    rw [Nat.div_eq_of_lt (by omega), Nat.div_self hw]
    omega) P.cap (Nat.le_refl _) (by
    intro i hi
    rw [Nat.div_self hw, Nat.add_div_left _ hw, Nat.div_eq_of_lt (by omega)])
  rw [second]
  have hall : within x (x + P.window) (((List.range P.cap).map (P.window + ·)).reverse ++
      ((List.range P.cap).map (x + ·)).reverse) = (((List.range P.cap).map (P.window + ·)).reverse ++
      ((List.range P.cap).map (x + ·)).reverse).length := by
    simp only [within, List.countP_eq_length, decide_eq_true_eq]
    intro s h
    rcases List.mem_append.mp h with h | h <;>
    · obtain ⟨i, hi, rfl⟩ := List.mem_map.mp (List.mem_reverse.mp h)
      have := List.mem_range.mp hi
      omega
  rw [hall]
  simp
  omega

/-- With the published figures: 400 dials to one key within 900 seconds, not 200. -/
theorem fixed_window_admits_400_dials_in_900s :
    within 700 1600 (fixedRun specParams (fixedRun specParams [] ((List.range 200).map (700 + ·)))
      ((List.range 200).map (900 + ·))) = 400 :=
  fixed_window_admits_double_cap specParams (by decide) (by decide) (by decide)

end RelayFormal.Pacing
