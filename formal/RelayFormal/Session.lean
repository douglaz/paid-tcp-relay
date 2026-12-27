import RelayFormal.Auth
import RelayFormal.Destination

/-!
# One connection: WIR-6 to WIR-8, WIR-10, WIR-12, WIR-13, PAS-3, PAS-5, PAS-9, DST-2, DST-4

`Unauthenticated → Authenticated → Open → Closed` is `awaiting/checking → admitted/dialing → opened →
closed`. The first is split because checking an AUTH takes time and data can arrive meanwhile (`WIR-8`),
the second because `DST-3` charges a dial when it starts, not when it is admitted. Every input arrives with its own `World` (clock, pass records, policy, DNS answers,
pacer), so the theorems hold however those change between inputs.
-/

namespace RelayFormal.Session

open RelayFormal.Auth RelayFormal.Destination

/-- The refusal reasons, a closed set (`WIR-7`). -/
inductive Reason where
  | auth | pass | destination | address | pace | dial
deriving DecidableEq, Repr

/-- `WIR-7`: 1011 for a failed dial, 1008 for a failed check. -/
def Reason.code : Reason → Nat
  | .dial => 1011
  | _ => 1008

/-- The pass record (`PAS-3`, `PAS-9`). It has no byte, duration or connection count. -/
structure Pass where
  expiry : Nat
  revoked : Bool
  retired : Bool
  hosts : List String

/-- Unexpired and neither revoked nor retired. Expiry is reached at `now = expiry`. -/
def Pass.liveAt (p : Pass) (now : Nat) : Bool := !p.revoked && !p.retired && decide (now < p.expiry)

structure World (Key : Type) where
  now : Nat
  passes : Key → Option Pass
  /-- One relay may serve both profiles, so this holds the `/v2/` options whichever profile a
  connection uses; `policyFor` decides whether they apply. -/
  policy : Policy
  /-- A name's answers in `DST-5`'s order, IPv4 before IPv6, not as the resolver returned them. -/
  answers : String → List Addr
  /-- The pacer's answer (`Pacing.admits`). It is asked about a pass, the recorded host and the address
  to dial; the port is not in reach. -/
  paceFree : Key → String → Addr → Bool

variable {Key Id Sig : Type} [DecidableEq Id]

/-- The policy a connection is judged by. Declared environment exclusions (`DST-4`) and tunnel
coverage (`DST-2`) exist under `/v2/` only: "`/v1/` gains no optional environment-exclusion
predicate". -/
def policyFor (ctx : Ctx) (p : Policy) : Policy :=
  match ctx.profile with
  | .v1 => p.withoutOptions
  | .v2 => p

/-- `WIR-6`: the six checks, in order, stopping at the first failure. -/
def check (C : Crypto Key Id Sig) (w : World Key) (c : Ctx) (ev : Event Key Id Sig) :
    Except Reason Addr :=
  if authOk C c w.now ev then
    match w.passes ev.body.pubkey with
    | none => .error .pass
    | some p =>
      if p.liveAt w.now then
        if p.hosts.contains c.host then
          match admitAnswers (policyFor c w.policy) c.port (w.answers c.host) with
          | none => .error .address
          | some a => if w.paceFree ev.body.pubkey c.host a then .ok a else .error .pace
        else .error .destination
      else .error .pass
  else .error .auth

/-- A successful check passed all six, on the state current at that moment. -/
theorem check_ok_iff (C : Crypto Key Id Sig) (w : World Key) (c : Ctx) (ev : Event Key Id Sig)
    (a : Addr) : check C w c ev = .ok a ↔
      authOk C c w.now ev = true ∧
      (∃ p, w.passes ev.body.pubkey = some p ∧ p.liveAt w.now = true ∧ c.host ∈ p.hosts) ∧
      admitAnswers (policyFor c w.policy) c.port (w.answers c.host) = some a ∧
      w.paceFree ev.body.pubkey c.host a = true := by
  unfold check
  constructor
  · intro h
    repeat' split at h
    all_goals simp_all
  · rintro ⟨h1, ⟨p, h2, h3, h4⟩, h5, h6⟩
    simp [h1, h2, h3, h4, h5, h6]

/-- An `auth` failure is reported as `auth` whatever the later checks would have said, so a caller
without a valid signature learns nothing about passes, records, addresses or pacing. -/
theorem auth_failure_reveals_nothing (C : Crypto Key Id Sig) (w : World Key) (c : Ctx)
    (ev : Event Key Id Sig) (h : authOk C c w.now ev = false) :
    check C w c ev = .error .auth := by
  simp [check, h]

/-! ## The machine -/

inductive Phase (Key Id Sig : Type) where
  | awaiting
  /-- The AUTH is complete and the six checks have not finished. -/
  | checking (ev : Event Key Id Sig)
  /-- `as` holds every answer the AUTH was accepted on; `a` is the one to dial. -/
  | admitted (k : Key) (a : Addr) (as : List Addr)
  | dialing (k : Key) (a : Addr)
  | opened (k : Key) (a : Addr)
  | closed

structure Conn (Key Id Sig : Type) where
  phase : Phase Key Id Sig
  /-- When the current deadline began: challenge sent, then AUTH accepted (`WIR-13`). -/
  since : Nat

inductive Input (Key Id Sig : Type) where
  | auth (ev : Event Key Id Sig)
  /-- The checks finish, on the state current at this moment. -/
  | checked
  /-- A text frame that is not an AUTH event. -/
  | text
  | binary (bytes : List UInt8)
  | clientClose
  | startDial
  | dialUp
  | dialFailed
  | tcpData (bytes : List UInt8)
  | tcpEof
  | tcpError
  | tick

inductive Action where
  | challenge (c : String)
  | refuse (r : Reason)
  | ok
  | dial (a : Addr)
  | cancelDial
  | dropTcp
  | toTcp (bytes : List UInt8)
  | toClient (bytes : List UInt8)
  | close (code : Nat)
deriving DecidableEq

def Action.isDial : Action → Bool
  | .dial _ => true
  | _ => false

def Action.isOk : Action → Bool
  | .ok => true
  | _ => false

/-- Application bytes, either way. -/
def Action.isData : Action → Bool
  | .toTcp _ => true
  | .toClient _ => true
  | _ => false

/-- The key an accepted connection runs under. -/
def Phase.key? : Phase Key Id Sig → Option Key
  | .admitted k _ _ => some k
  | .dialing k _ => some k
  | .opened k _ => some k
  | _ => none

/-- Why a pass no longer supports a connection. `/v2/` (`PAS-9`): revoked, retired, expired, or the
host was removed. `/v1/` (`PAS-5`): revoked only. -/
def policyFailure (ctx : Ctx) (w : World Key) (k : Key) : Option Reason :=
  match ctx.profile, w.passes k with
  | .v2, none => some .pass
  | .v2, some p =>
    if p.liveAt w.now then if p.hosts.contains ctx.host then none else some .destination
    else some .pass
  | .v1, none => none
  | .v1, some p => if p.revoked then some .pass else none

/-- `WIR-13`, `/v2/` only. The deadline is reached at equality, so one timer set for it is enough, and
an input that arrives at that instant is too late. -/
def deadlineFailure (ctx : Ctx) (w : World Key) (c : Conn Key Id Sig) : Option Reason :=
  match ctx.profile, c.phase with
  | .v2, .awaiting => if c.since + ctx.authTimeout ≤ w.now then some .auth else none
  | .v2, .admitted _ _ _ => if c.since + ctx.dialTimeout ≤ w.now then some .dial else none
  | .v2, .dialing _ _ => if c.since + ctx.dialTimeout ≤ w.now then some .dial else none
  | _, _ => none

/-- `WIR-12` policy termination and `WIR-13` expiry, decided before the input is looked at. -/
def gate (ctx : Ctx) (w : World Key) (c : Conn Key Id Sig) : Option Reason :=
  match c.phase.key? with
  | some k => (policyFailure ctx w k).or (deadlineFailure ctx w c)
  | none => deadlineFailure ctx w c

/-- What termination sends: refusal JSON only before OK (`WIR-12`). A dial that succeeds in the same
step is already a TCP connection, so it is closed rather than cancelled. -/
def terminate (p : Phase Key Id Sig) (i : Input Key Id Sig) (r : Reason) : List Action :=
  match p, i with
  | .opened _ _, _ => [.dropTcp, .close r.code]
  | .dialing _ _, .dialUp => [.dropTcp, .refuse r, .close r.code]
  | _, _ => [.cancelDial, .refuse r, .close r.code]

/-- Effect of an input on a connection the gate let through. -/
def handle (C : Crypto Key Id Sig) (ctx : Ctx) (w : World Key) (p : Phase Key Id Sig)
    (i : Input Key Id Sig) : Phase Key Id Sig × List Action :=
  match p, i with
  -- waiting for AUTH
  | .awaiting, .auth ev => (.checking ev, [])
  | .awaiting, .text => (.closed, [.refuse .auth, .close 1008])
  | .awaiting, .binary _ => (.closed, [.close 1002])
  | .awaiting, .clientClose => (.closed, [.close 1000])
  | .awaiting, _ => (.awaiting, [])
  -- AUTH received: the checks run, and anything else the client sends is early (WIR-8)
  | .checking ev, .checked =>
    match check C w ctx ev with
    | .error r => (.closed, [.refuse r, .close r.code])
    | .ok a => (.admitted ev.body.pubkey a (w.answers ctx.host), [])
  | .checking _, .auth _ => (.closed, [.close 1002])
  | .checking _, .text => (.closed, [.close 1002])
  | .checking _, .binary _ => (.closed, [.close 1002])
  | .checking _, .clientClose => (.closed, [.close 1000])
  | .checking ev, _ => (.checking ev, [])
  -- accepted, dial not started: re-check every answer and pace at initiation (DST-3 to DST-5)
  | .admitted k a as, .startDial =>
    if admitAnswers (policyFor ctx w.policy) ctx.port as = some a then
      if w.paceFree k ctx.host a then (.dialing k a, [.dial a])
      else (.closed, [.refuse .pace, .close 1008])
    else (.closed, [.refuse .address, .close 1008])
  | .admitted _ _ _, .auth _ => (.closed, [.close 1002])
  | .admitted _ _ _, .text => (.closed, [.close 1002])
  | .admitted _ _ _, .binary _ => (.closed, [.close 1002])
  | .admitted _ _ _, .clientClose => (.closed, [.close 1000])
  | .admitted k a as, _ => (.admitted k a as, [])
  -- dial in progress
  | .dialing k a, .dialUp => (.opened k a, [.ok])
  | .dialing _ _, .dialFailed => (.closed, [.refuse .dial, .close 1011])
  | .dialing _ _, .auth _ => (.closed, [.cancelDial, .close 1002])
  | .dialing _ _, .text => (.closed, [.cancelDial, .close 1002])
  | .dialing _ _, .binary _ => (.closed, [.cancelDial, .close 1002])
  | .dialing _ _, .clientClose => (.closed, [.cancelDial, .close 1000])
  | .dialing k a, _ => (.dialing k a, [])
  -- after OK
  | .opened k a, .binary b => (.opened k a, [.toTcp b])
  | .opened k a, .tcpData b => (.opened k a, [.toClient b])
  | .opened _ _, .auth _ => (.closed, [.dropTcp, .close 1002])
  | .opened _ _, .text => (.closed, [.dropTcp, .close 1002])
  | .opened _ _, .clientClose => (.closed, [.dropTcp, .close 1000])
  | .opened _ _, .tcpEof => (.closed, [.dropTcp, .close 1000])
  | .opened _ _, .tcpError => (.closed, [.dropTcp, .close 1011])
  | .opened k a, _ => (.opened k a, [])
  -- terminal: a late successful dial is dropped
  | .closed, .dialUp => (.closed, [.dropTcp])
  | .closed, _ => (.closed, [])

/-- The deadline clock restarts when AUTH is accepted. -/
def nextSince (now since : Nat) : Phase Key Id Sig → Phase Key Id Sig → Nat
  | .checking _, .admitted _ _ _ => now
  | _, _ => since

def step (C : Crypto Key Id Sig) (ctx : Ctx) (w : World Key) (c : Conn Key Id Sig)
    (i : Input Key Id Sig) : Conn Key Id Sig × List Action :=
  match gate ctx w c with
  | some r => (⟨.closed, c.since⟩, terminate c.phase i r)
  | none =>
    let r := handle C ctx w c.phase i
    (⟨r.1, nextSince w.now c.since c.phase r.1⟩, r.2)

/-- Reachable connections with everything received and everything done so far, newest first. -/
inductive Reach (C : Crypto Key Id Sig) (ctx : Ctx) (t0 : Nat) :
    Conn Key Id Sig → List (World Key × Input Key Id Sig) → List Action → Prop where
  | start : Reach C ctx t0 ⟨.awaiting, t0⟩ [] [.challenge ctx.challenge]
  | step {c ins outs} (w : World Key) (i : Input Key Id Sig) : Reach C ctx t0 c ins outs →
      Reach C ctx t0 (step C ctx w c i).1 ((w, i) :: ins) ((step C ctx w c i).2 ++ outs)

/-- An AUTH was received, and checks finished since then that it passed for key `k` and address `a`. -/
def Accepted (C : Crypto Key Id Sig) (ctx : Ctx) (ins : List (World Key × Input Key Id Sig))
    (k : Key) (a : Addr) : Prop :=
  ∃ w ev, (w, Input.checked) ∈ ins ∧ (∃ w0, (w0, Input.auth ev) ∈ ins) ∧
    check C w ctx ev = .ok a ∧ ev.body.pubkey = k

def dials (outs : List Action) : Nat := outs.countP Action.isDial
def oks (outs : List Action) : Nat := outs.countP Action.isOk
def datas (outs : List Action) : Nat := outs.countP Action.isData

/-- What each phase says about the past. -/
def Inv (C : Crypto Key Id Sig) (ctx : Ctx) (ins : List (World Key × Input Key Id Sig))
    (outs : List Action) : Phase Key Id Sig → Prop
  | .awaiting => dials outs = 0 ∧ oks outs = 0 ∧ datas outs = 0
  | .checking ev => (∃ w0, (w0, Input.auth ev) ∈ ins) ∧ dials outs = 0 ∧ oks outs = 0 ∧ datas outs = 0
  | .admitted k a _ => Accepted C ctx ins k a ∧ dials outs = 0 ∧ oks outs = 0 ∧ datas outs = 0
  | .dialing k a => Accepted C ctx ins k a ∧ Action.dial a ∈ outs ∧ dials outs = 1 ∧
      oks outs = 0 ∧ datas outs = 0
  | .opened k a => Accepted C ctx ins k a ∧ Action.dial a ∈ outs ∧ dials outs = 1 ∧ oks outs = 1
  | .closed => dials outs ≤ 1 ∧ oks outs ≤ dials outs

theorem Accepted.mono {C : Crypto Key Id Sig} {ctx : Ctx}
    {ins : List (World Key × Input Key Id Sig)} {k : Key} {a : Addr}
    (h : Accepted C ctx ins k a) (x : World Key × Input Key Id Sig) :
    Accepted C ctx (x :: ins) k a := by
  obtain ⟨w, ev, hm, ⟨w0, h0⟩, hc, hk⟩ := h
  exact ⟨w, ev, List.mem_cons_of_mem _ hm, ⟨w0, List.mem_cons_of_mem _ h0⟩, hc, hk⟩

/-- Every phase implies the bounds that survive closing. -/
theorem Inv.bounds {C : Crypto Key Id Sig} {ctx : Ctx}
    {ins : List (World Key × Input Key Id Sig)} {outs : List Action} {p : Phase Key Id Sig}
    (h : Inv C ctx ins outs p) : dials outs ≤ 1 ∧ oks outs ≤ dials outs := by
  cases p <;> simp only [Inv] at h <;> omega

omit [DecidableEq Id] in
theorem terminate_quiet (p : Phase Key Id Sig) (i : Input Key Id Sig) (r : Reason) :
    dials (terminate p i r) = 0 ∧ oks (terminate p i r) = 0 ∧ datas (terminate p i r) = 0 := by
  cases p <;> cases i <;> exact ⟨rfl, rfl, rfl⟩

theorem dials_append (x y : List Action) : dials (x ++ y) = dials x + dials y :=
  List.countP_append
theorem oks_append (x y : List Action) : oks (x ++ y) = oks x + oks y := List.countP_append
theorem datas_append (x y : List Action) : datas (x ++ y) = datas x + datas y :=
  List.countP_append

theorem inv_handle (C : Crypto Key Id Sig) (ctx : Ctx) (w : World Key) (p : Phase Key Id Sig)
    (i : Input Key Id Sig) (ins : List (World Key × Input Key Id Sig)) (outs : List Action)
    (h : Inv C ctx ins outs p) :
    Inv C ctx ((w, i) :: ins) ((handle C ctx w p i).2 ++ outs) (handle C ctx w p i).1 := by
  cases p with
  | awaiting =>
    cases i with
    | auth ev => exact ⟨⟨w, List.mem_cons_self⟩, h⟩
    | _ =>
      simp only [handle, Inv, dials, oks, datas] at *
      simp [Action.isDial, Action.isOk, h]
  | checking ev =>
    obtain ⟨⟨w0, hm⟩, hr⟩ := h
    have kept : ∃ w0, (w0, Input.auth ev) ∈ (w, i) :: ins := ⟨w0, List.mem_cons_of_mem _ hm⟩
    cases i with
    | checked =>
      simp only [handle]
      cases hc : check C w ctx ev with
      | error r =>
        simp only [Inv, dials, oks, datas] at *
        simp [Action.isDial, Action.isOk, hr]
      | ok a => exact ⟨⟨w, ev, List.mem_cons_self, kept, hc, rfl⟩, hr⟩
    | auth _ | text | binary _ | clientClose =>
      simp only [handle, Inv, dials, oks, datas] at *
      simp [Action.isDial, Action.isOk, hr]
    | _ => exact ⟨kept, hr⟩
  | admitted k a as =>
    obtain ⟨ha, hr⟩ := h
    cases i with
    | startDial =>
      simp only [handle]
      split
      · split
        · refine ⟨ha.mono _, by simp, ?_⟩
          simp only [dials, oks, datas] at *
          simp [List.countP_cons, Action.isDial, Action.isOk, Action.isData, hr]
        · simp only [Inv, dials, oks, datas] at *
          simp [Action.isDial, Action.isOk, hr]
      · simp only [Inv, dials, oks, datas] at *
        simp [Action.isDial, Action.isOk, hr]
    | checked => exact ⟨ha.mono _, hr⟩
    | dialUp => exact ⟨ha.mono _, hr⟩
    | dialFailed => exact ⟨ha.mono _, hr⟩
    | tcpData b => exact ⟨ha.mono _, hr⟩
    | tcpEof => exact ⟨ha.mono _, hr⟩
    | tcpError => exact ⟨ha.mono _, hr⟩
    | tick => exact ⟨ha.mono _, hr⟩
    | _ =>
      simp only [handle, Inv, dials, oks, datas] at *
      simp [Action.isDial, Action.isOk, hr]
  | dialing k a =>
    obtain ⟨ha, hm, hr⟩ := h
    cases i with
    | dialUp =>
      refine ⟨ha.mono _, List.mem_append_right _ hm, ?_⟩
      simp only [handle, dials, oks, datas] at *
      simp [List.countP_cons, Action.isDial, Action.isOk, hr]
    | startDial => exact ⟨ha.mono _, hm, hr⟩
    | checked => exact ⟨ha.mono _, hm, hr⟩
    | tcpData b => exact ⟨ha.mono _, hm, hr⟩
    | tcpEof => exact ⟨ha.mono _, hm, hr⟩
    | tcpError => exact ⟨ha.mono _, hm, hr⟩
    | tick => exact ⟨ha.mono _, hm, hr⟩
    | _ =>
      simp only [handle, Inv, dials, oks, datas] at *
      simp [Action.isDial, Action.isOk, hr]
  | opened k a =>
    obtain ⟨ha, hm, hr⟩ := h
    cases i with
    | binary b =>
      refine ⟨ha.mono _, List.mem_append_right _ hm, ?_⟩
      simp only [handle, dials, oks] at *
      simp [Action.isDial, Action.isOk, hr]
    | tcpData b =>
      refine ⟨ha.mono _, List.mem_append_right _ hm, ?_⟩
      simp only [handle, dials, oks] at *
      simp [Action.isDial, Action.isOk, hr]
    | startDial => exact ⟨ha.mono _, hm, hr⟩
    | checked => exact ⟨ha.mono _, hm, hr⟩
    | dialUp => exact ⟨ha.mono _, hm, hr⟩
    | dialFailed => exact ⟨ha.mono _, hm, hr⟩
    | tick => exact ⟨ha.mono _, hm, hr⟩
    | _ =>
      simp only [handle, Inv, dials, oks] at *
      simp [Action.isDial, Action.isOk, hr]
  | closed =>
    cases i <;> simp only [handle, Inv, dials, oks] at * <;>
      simp [Action.isDial, Action.isOk, h]

theorem reach_inv (C : Crypto Key Id Sig) (ctx : Ctx) (t0 : Nat) (c : Conn Key Id Sig)
    (ins : List (World Key × Input Key Id Sig)) (outs : List Action)
    (h : Reach C ctx t0 c ins outs) : Inv C ctx ins outs c.phase := by
  induction h with
  | start => exact ⟨rfl, rfl, rfl⟩
  | @step c ins outs w i _ ih =>
    unfold step
    cases hg : gate ctx w c with
    | some r =>
      have hb := ih.bounds
      have hq := terminate_quiet c.phase i r
      simp only [Inv, dials_append, oks_append]
      omega
    | none => exact inv_handle C ctx w c.phase i ins outs ih

/-! ## WIR-10 and the state machine -/

omit [DecidableEq Id] in
theorem mem_terminate_not_effect {p : Phase Key Id Sig} {i : Input Key Id Sig} {r : Reason} {x : Action}
    (h : x ∈ terminate p i r) : x.isDial = false ∧ x.isOk = false ∧ x.isData = false := by
  cases p <;> cases i <;> simp only [terminate, List.mem_cons, List.not_mem_nil, or_false] at h <;>
    rcases h with rfl | rfl | rfl <;> exact ⟨rfl, rfl, rfl⟩

/-- **First invariant of `WIR-10`.** A dial starts only after an AUTH already received on this
connection passed all six checks for exactly the address being dialed; at that moment every answer
it was accepted on and the pacer are checked again, and under `/v2/` the pass is still good. -/
theorem no_dial_before_auth_accepted (C : Crypto Key Id Sig) (ctx : Ctx) (t0 : Nat) (c : Conn Key Id Sig)
    (ins : List (World Key × Input Key Id Sig)) (outs : List Action)
    (h : Reach C ctx t0 c ins outs) (w : World Key) (i : Input Key Id Sig) (a : Addr)
    (hd : Action.dial a ∈ (step C ctx w c i).2) :
    ∃ k as, c.phase = .admitted k a as ∧ Accepted C ctx ins k a ∧
      admitTarget (policyFor ctx w.policy) ctx.port a = true ∧ w.paceFree k ctx.host a = true := by
  have inv := reach_inv C ctx t0 c ins outs h
  unfold step at hd
  cases hg : gate ctx w c with
  | some r =>
    rw [hg] at hd
    have := (mem_terminate_not_effect hd).1
    cases this
  | none =>
    rw [hg] at hd
    simp only at hd
    cases hp : c.phase with
    | admitted k b as =>
      rw [hp] at hd inv
      cases i <;> simp only [handle] at hd <;> try (simp at hd; done)
      split at hd
      · next h1 =>
        split at hd
        · next h2 =>
          simp only [List.mem_singleton, Action.dial.injEq] at hd
          subst hd
          exact ⟨k, as, rfl, inv.1, (dialed_address_was_checked _ _ _ _ h1).2, h2⟩
        · simp at hd
      · simp at hd
    | checking ev =>
      rw [hp] at hd
      cases i <;> simp only [handle] at hd <;> try (simp at hd; done)
      split at hd <;> simp at hd
    | _ =>
      rw [hp] at hd
      cases i <;> simp [handle] at hd

/-- **Second invariant of `WIR-10`.** Application bytes move, either way, only after OK. -/
theorem no_byte_before_ok (C : Crypto Key Id Sig) (ctx : Ctx) (t0 : Nat) (c : Conn Key Id Sig)
    (ins : List (World Key × Input Key Id Sig)) (outs : List Action)
    (h : Reach C ctx t0 c ins outs) (w : World Key) (i : Input Key Id Sig) (x : Action)
    (hx : x ∈ (step C ctx w c i).2) (data : x.isData = true) :
    gate ctx w c = none ∧ (∃ k a, c.phase = .opened k a ∧ Accepted C ctx ins k a) ∧
      Action.ok ∈ outs := by
  have inv := reach_inv C ctx t0 c ins outs h
  unfold step at hx
  cases hg : gate ctx w c with
  | some r =>
    rw [hg] at hx
    have := (mem_terminate_not_effect hx).2.2
    simp [this] at data
  | none =>
    rw [hg] at hx
    simp only at hx
    refine ⟨rfl, ?_⟩
    cases hp : c.phase with
    | opened k a =>
      rw [hp] at inv
      refine ⟨⟨k, a, rfl, inv.1⟩, ?_⟩
      have h1 : 0 < oks outs := by have := inv.2.2.2; omega
      obtain ⟨y, hy, hok⟩ := List.countP_pos_iff.mp h1
      cases y <;> simp [Action.isOk] at hok
      exact hy
    | awaiting =>
      rw [hp] at hx
      cases i <;> simp [handle] at hx
      case text => rcases hx with rfl | rfl <;> cases data
      all_goals (subst hx; cases data)
    | checking ev =>
      rw [hp] at hx
      cases i <;> simp only [handle] at hx
      case checked => split at hx <;> simp at hx <;> rcases hx with rfl | rfl <;> cases data
      all_goals (simp at hx; try (rcases hx with rfl | rfl <;> cases data))
      all_goals (subst hx; cases data)
    | admitted k a as =>
      rw [hp] at hx
      cases i <;> simp only [handle] at hx
      case startDial =>
        repeat' split at hx
        all_goals simp at hx
        · subst hx; cases data
        · rcases hx with rfl | rfl <;> cases data
        · rcases hx with rfl | rfl <;> cases data
      all_goals simp at hx
      all_goals (subst hx; cases data)
    | dialing k a =>
      rw [hp] at hx
      cases i <;> simp [handle] at hx
      case dialUp => subst hx; cases data
      all_goals (rcases hx with rfl | rfl <;> cases data)
    | closed =>
      rw [hp] at hx
      cases i <;> simp [handle] at hx
      subst hx; cases data

/-- `DST-4`, `DST-5`: if any answer the AUTH was accepted on is no longer admitted when the queued dial
would start, no dial starts and the refusal is `address`, whichever answer was going to be dialed. -/
theorem queued_dial_rechecks_every_answer (C : Crypto Key Id Sig) (ctx : Ctx) (w : World Key)
    (k : Key) (a b : Addr) (as : List Addr) (since : Nat) (mem : b ∈ as)
    (bad : admitTarget (policyFor ctx w.policy) ctx.port b = false)
    (ungated : gate ctx w (⟨.admitted k a as, since⟩ : Conn Key Id Sig) = none) :
    step C ctx w ⟨.admitted k a as, since⟩ .startDial =
      (⟨.closed, since⟩, [.refuse .address, .close 1008]) := by
  have := dns_any_forbidden_answer_refused _ ctx.port as b mem bad
  simp [step, ungated, handle, this, nextSince]

/-- `WIR-12`: a dial that succeeds is either acknowledged or closed, also when it completes in the step
that ends the connection, or after it. -/
theorem completed_dial_opened_or_dropped (C : Crypto Key Id Sig) (ctx : Ctx) (w : World Key)
    (c : Conn Key Id Sig) (started : (∃ k a, c.phase = .dialing k a) ∨ c.phase = .closed) :
    Action.ok ∈ (step C ctx w c .dialUp).2 ∨ Action.dropTcp ∈ (step C ctx w c .dialUp).2 := by
  rcases started with ⟨k, a, hp⟩ | hp
  · unfold step
    rw [hp]
    split <;> simp [terminate, handle]
  · have hg : gate ctx w c = none := by
      cases hv : ctx.profile <;> simp [gate, deadlineFailure, hp, hv, Phase.key?]
    simp [step, hg, hp, handle]

/-- OK means "authorized and connected": it is sent only in the step where a started dial reports that
TCP is up, and that dial went to an address an accepted AUTH obtained. -/
theorem ok_only_after_dial (C : Crypto Key Id Sig) (ctx : Ctx) (t0 : Nat) (c : Conn Key Id Sig)
    (ins : List (World Key × Input Key Id Sig)) (outs : List Action)
    (h : Reach C ctx t0 c ins outs) (w : World Key) (i : Input Key Id Sig)
    (hx : Action.ok ∈ (step C ctx w c i).2) :
    ∃ k a, c.phase = .dialing k a ∧ i = .dialUp ∧ Accepted C ctx ins k a ∧ Action.dial a ∈ outs := by
  have inv := reach_inv C ctx t0 c ins outs h
  unfold step at hx
  cases hg : gate ctx w c with
  | some r =>
    rw [hg] at hx
    have := (mem_terminate_not_effect hx).2.1
    cases this
  | none =>
    rw [hg] at hx
    simp only at hx
    cases hp : c.phase with
    | dialing k a =>
      rw [hp] at inv hx
      have up : i = .dialUp := by cases i <;> simp [handle] at hx ⊢
      exact ⟨k, a, rfl, up, inv.1, inv.2.1⟩
    | checking ev =>
      rw [hp] at hx
      cases i <;> simp only [handle] at hx <;> try (simp at hx; done)
      split at hx <;> simp at hx
    | admitted k a as =>
      rw [hp] at hx
      cases i <;> simp only [handle] at hx <;> try (simp at hx; done)
      repeat' split at hx
      all_goals simp at hx
    | _ =>
      rw [hp] at hx
      cases i <;> simp [handle] at hx

/-- One connection starts at most one dial and sends at most one OK, over its whole life. -/
theorem at_most_one_dial_and_ok (C : Crypto Key Id Sig) (ctx : Ctx) (t0 : Nat) (c : Conn Key Id Sig)
    (ins : List (World Key × Input Key Id Sig)) (outs : List Action)
    (h : Reach C ctx t0 c ins outs) : dials outs ≤ 1 ∧ oks outs ≤ 1 := by
  have := (reach_inv C ctx t0 c ins outs h).bounds
  omega

/-- A challenge is spent by the first AUTH frame, valid or not: the connection never waits for
AUTH again. -/
theorem challenge_is_single_use (C : Crypto Key Id Sig) (ctx : Ctx) (w : World Key) (c : Conn Key Id Sig)
    (i : Input Key Id Sig) (spent : c.phase ≠ .awaiting ∨ ∃ ev, i = .auth ev) :
    (step C ctx w c i).1.phase ≠ .awaiting := by
  unfold step
  cases hg : gate ctx w c with
  | some r => simp
  | none =>
    simp only
    cases hp : c.phase with
    | awaiting =>
      rcases spent with h | ⟨ev, rfl⟩
      · exact absurd hp h
      · simp [handle]
    | checking ev =>
      cases i <;> simp only [handle] <;> try (simp; done)
      split <;> simp
    | admitted k a as =>
      cases i <;> simp only [handle] <;> try (simp; done)
      repeat' split
      all_goals simp
    | _ => cases i <;> simp [handle]

/-- Closed is terminal: no OK, dial, refusal or byte follows. All that can still happen is dropping
a dial that succeeds late (`WIR-12`). -/
theorem closed_is_terminal (C : Crypto Key Id Sig) (ctx : Ctx) (w : World Key) (c : Conn Key Id Sig)
    (i : Input Key Id Sig) (hc : c.phase = .closed) :
    (step C ctx w c i).1.phase = .closed ∧ ∀ x ∈ (step C ctx w c i).2, x = .dropTcp := by
  have hg : gate ctx w c = none := by
    simp only [gate, deadlineFailure, hc, Phase.key?]
    cases ctx.profile <;> rfl
  unfold step
  rw [hg, hc]
  cases i <;> simp [handle]

/-- `WIR-7`: every refusal closes the connection in the same step with that reason's code. -/
theorem refusal_closes_with_code (C : Crypto Key Id Sig) (ctx : Ctx) (w : World Key) (c : Conn Key Id Sig)
    (i : Input Key Id Sig) (r : Reason) (hr : Action.refuse r ∈ (step C ctx w c i).2) :
    (step C ctx w c i).1.phase = .closed ∧ Action.close r.code ∈ (step C ctx w c i).2 := by
  unfold step at hr ⊢
  cases hg : gate ctx w c with
  | some r' =>
    rw [hg] at hr
    simp only at hr ⊢
    cases hp : c.phase <;> cases i <;> rw [hp] at hr <;> simp [terminate] at hr ⊢ <;> rw [hr]
  | none =>
    rw [hg] at hr
    simp only at hr ⊢
    cases hp : c.phase with
    | awaiting =>
      rw [hp] at hr
      cases i <;> simp [handle] at hr ⊢
      subst hr; rfl
    | checking ev =>
      rw [hp] at hr
      cases i <;> simp only [handle] at hr ⊢ <;> try (simp at hr; done)
      split at hr <;> simp at hr
      next => simp [hr]
    | admitted k a as =>
      rw [hp] at hr
      cases i <;> simp only [handle] at hr ⊢ <;> try (simp at hr; done)
      repeat' split at hr
      all_goals simp at hr
      all_goals (subst hr; simp_all [Reason.code])
    | dialing k a =>
      rw [hp] at hr
      cases i <;> simp [handle] at hr ⊢
      subst hr; rfl
    | _ =>
      rw [hp] at hr
      cases i <;> simp [handle] at hr

/-- Both profiles, `WIR-8` and `WIR-12`: any client data, text included, after the AUTH message and
before OK closes with 1002, sends no refusal JSON, starts nothing and forwards nothing, whether or not
the checks have finished. -/
theorem early_client_data_closes_1002 (C : Crypto Key Id Sig) (ctx : Ctx) (w : World Key)
    (c : Conn Key Id Sig) (i : Input Key Id Sig)
    (pending : (∃ ev, c.phase = .checking ev) ∨ (∃ k a as, c.phase = .admitted k a as) ∨
      ∃ k a, c.phase = .dialing k a) (pass_ok : gate ctx w c = none)
    (data : i = .text ∨ (∃ b, i = .binary b) ∨ ∃ ev, i = .auth ev) :
    (step C ctx w c i).1.phase = .closed ∧
      ((step C ctx w c i).2 = [.close 1002] ∨ (step C ctx w c i).2 = [.cancelDial, .close 1002]) := by
  unfold step
  rw [pass_ok]
  rcases pending with ⟨_, hp⟩ | ⟨_, _, _, hp⟩ | ⟨_, _, hp⟩ <;> rw [hp] <;>
    rcases data with rfl | ⟨b, rfl⟩ | ⟨ev, rfl⟩ <;> simp [handle]

/-! ## Destination policy per profile -/

/-- Both profiles, `DST-4`: an address is dialed only while the self inventory is current and the
address is public unicast and not the relay's own, with no help from any `/v2/` option. -/
theorem dialed_address_meets_dst4 (C : Crypto Key Id Sig) (ctx : Ctx) (t0 : Nat) (c : Conn Key Id Sig)
    (ins : List (World Key × Input Key Id Sig)) (outs : List Action)
    (h : Reach C ctx t0 c ins outs) (w : World Key) (i : Input Key Id Sig) (a : Addr)
    (hd : Action.dial a ∈ (step C ctx w c i).2) :
    w.policy.inventoryCurrent = true ∧ admitAddr w.policy.withoutOptions a = true := by
  obtain ⟨_, _, _, _, ht, _⟩ := no_dial_before_auth_accepted C ctx t0 c ins outs h w i a hd
  have : admitTarget w.policy.withoutOptions ctx.port a = true := by
    unfold policyFor at ht
    split at ht
    · exact ht
    · exact options_only_refuse _ _ _ ht
  simp only [admitTarget, Bool.and_eq_true] at this
  exact ⟨(admitted_address_sound _ a this.2).1, this.2⟩

/-- `/v2/`, `DST-2` and `DST-4`: nothing is dialed outside the declared port and family coverage, in
an excluded environment range, or while the environment inventory is not current. -/
theorem v2_dial_respects_options (C : Crypto Key Id Sig) (ctx : Ctx) (hv : ctx.profile = .v2)
    (t0 : Nat) (c : Conn Key Id Sig) (ins : List (World Key × Input Key Id Sig)) (outs : List Action)
    (h : Reach C ctx t0 c ins outs) (w : World Key) (i : Input Key Id Sig) (a : Addr)
    (hd : Action.dial a ∈ (step C ctx w c i).2) :
    w.policy.coversPort ctx.port = true ∧ w.policy.envCurrent = true ∧
      match a with
      | .v4 x => w.policy.covers4 = true ∧ ∀ r ∈ w.policy.env4, r.has x.val = false
      | .v6 x => w.policy.covers6 = true ∧ ∀ r ∈ w.policy.env6, r.has x.val = false := by
  obtain ⟨_, _, _, _, ht, _⟩ := no_dial_before_auth_accepted C ctx t0 c ins outs h w i a hd
  simp only [policyFor, hv, admitTarget, Bool.and_eq_true] at ht
  have s := admitted_address_sound _ a ht.2
  refine ⟨ht.1, s.2.1, ?_⟩
  cases a with
  | v4 x =>
    have := ht.2
    simp only [admitAddr, Bool.and_eq_true] at this
    exact ⟨this.1, s.2.2.2.2⟩
  | v6 x =>
    have := ht.2
    simp only [admitAddr, Bool.and_eq_true] at this
    exact ⟨this.1, s.2.2.2.1⟩

/-- `/v1/`: the options change nothing. Two policies that differ only in them give the same step on
every input, so a `/v1/` connection is never refused because of one. -/
theorem v1_step_ignores_options (C : Crypto Key Id Sig) (ctx : Ctx) (hv : ctx.profile = .v1)
    (w : World Key) (p : Policy) (same : p.withoutOptions = w.policy.withoutOptions)
    (c : Conn Key Id Sig) (i : Input Key Id Sig) :
    step C ctx { w with policy := p } c i = step C ctx w c i := by
  have hp : policyFor ctx p = policyFor ctx w.policy := by simp [policyFor, hv, same]
  have hc : ∀ ev, check C { w with policy := p } ctx ev = check C w ctx ev := fun ev => by
    simp only [check, hp]
  have hh : handle C ctx { w with policy := p } c.phase i = handle C ctx w c.phase i := by
    unfold handle
    simp only [hc, hp]
  have hg : gate ctx { w with policy := p } c = gate ctx w c := rfl
  unfold step
  rw [hg, hh]

/-! ## Pass lifetime -/

/-- `/v2/`, `PAS-9`: nothing is dialed, acknowledged or forwarded at a moment when the pass is
missing, expired, revoked or retired, or no longer records the host. This is the set's own "no
unpaid forwarding" rule. -/
theorem v2_no_effect_without_live_pass (C : Crypto Key Id Sig) (ctx : Ctx) (hv : ctx.profile = .v2)
    (t0 : Nat) (c : Conn Key Id Sig) (ins : List (World Key × Input Key Id Sig)) (outs : List Action)
    (h : Reach C ctx t0 c ins outs) (w : World Key) (i : Input Key Id Sig) (x : Action)
    (hx : x ∈ (step C ctx w c i).2) (eff : x.isDial = true ∨ x.isOk = true ∨ x.isData = true) :
    ∃ k p, c.phase.key? = some k ∧ w.passes k = some p ∧ p.liveAt w.now = true ∧
      ctx.host ∈ p.hosts := by
  have hk : gate ctx w c = none ∧ ∃ k, c.phase.key? = some k := by
    have hgn : gate ctx w c = none := by
      cases hg : gate ctx w c with
      | none => rfl
      | some r =>
        unfold step at hx
        rw [hg] at hx
        have := mem_terminate_not_effect hx
        simp [this] at eff
    refine ⟨hgn, ?_⟩
    rcases eff with e | e | e
    · cases x <;> simp [Action.isDial] at e
      obtain ⟨k, _, hp, _⟩ := no_dial_before_auth_accepted C ctx t0 c ins outs h w i _ hx
      exact ⟨k, by simp [hp, Phase.key?]⟩
    · cases x <;> simp [Action.isOk] at e
      obtain ⟨k, a, hp, _⟩ := ok_only_after_dial C ctx t0 c ins outs h w i hx
      exact ⟨k, by simp [hp, Phase.key?]⟩
    · obtain ⟨_, ⟨k, a, hp, _⟩, _⟩ := no_byte_before_ok C ctx t0 c ins outs h w i x hx e
      exact ⟨k, by simp [hp, Phase.key?]⟩
  obtain ⟨hg, k, hk⟩ := hk
  simp only [gate, hk, policyFailure, hv] at hg
  cases hp : w.passes k with
  | none => simp [hp] at hg
  | some p =>
    simp only [hp] at hg
    split at hg
    · next h1 =>
      split at hg
      · next h2 => exact ⟨k, p, hk, hp, h1, by simpa using h2⟩
      · simp at hg
    · simp at hg

/-- `/v2/`: the first input at or after expiry closes the connection. -/
theorem v2_expiry_terminates (C : Crypto Key Id Sig) (ctx : Ctx) (hv : ctx.profile = .v2)
    (c : Conn Key Id Sig) (k : Key) (hk : c.phase.key? = some k) (w : World Key) (p : Pass)
    (hp : w.passes k = some p) (expired : p.expiry ≤ w.now) (i : Input Key Id Sig) :
    (step C ctx w c i).1.phase = .closed ∧ Action.close 1008 ∈ (step C ctx w c i).2 := by
  have hl : p.liveAt w.now = false := by
    simp only [Pass.liveAt, Bool.and_eq_false_iff, decide_eq_false_iff_not]
    right; omega
  have hg : gate ctx w c = some .pass := by simp [gate, hk, policyFailure, hv, hp, hl]
  unfold step
  rw [hg]
  cases c.phase <;> cases i <;> simp [terminate, Reason.code]

/-- Both profiles, `PAS-5`: the first input after revocation closes the connection with 1008. -/
theorem revocation_terminates (C : Crypto Key Id Sig) (ctx : Ctx) (c : Conn Key Id Sig) (k : Key)
    (hk : c.phase.key? = some k) (w : World Key) (p : Pass) (hp : w.passes k = some p)
    (revoked : p.revoked = true) (i : Input Key Id Sig) :
    (step C ctx w c i).1.phase = .closed ∧ Action.close 1008 ∈ (step C ctx w c i).2 := by
  have hg : gate ctx w c = some .pass := by
    cases hv : ctx.profile <;> simp [gate, hk, policyFailure, hv, hp, revoked, Pass.liveAt]
  unfold step
  rw [hg]
  cases c.phase <;> cases i <;> simp [terminate, Reason.code]

/-- `/v2/`, `WIR-13`: neither an unauthenticated connection nor a pending dial outlives its
deadline. The first input at the deadline, a timer tick included, closes it. -/
theorem v2_deadlines_enforced (C : Crypto Key Id Sig) (ctx : Ctx) (hv : ctx.profile = .v2)
    (c : Conn Key Id Sig) (w : World Key) (i : Input Key Id Sig)
    (late : (c.phase = .awaiting ∧ c.since + ctx.authTimeout ≤ w.now) ∨
      ((∃ k a, (∃ as, c.phase = .admitted k a as) ∨ c.phase = .dialing k a) ∧
        c.since + ctx.dialTimeout ≤ w.now)) :
    (step C ctx w c i).1.phase = .closed := by
  have hg : ∃ r, gate ctx w c = some r := by
    rcases late with ⟨hp, ht⟩ | ⟨⟨k, a, hp⟩, ht⟩
    · exact ⟨.auth, by simp [gate, hp, Phase.key?, deadlineFailure, hv, ht]⟩
    · rcases hp with ⟨as, hp⟩ | hp <;>
      · simp only [gate, hp, Phase.key?, deadlineFailure, hv, ht, ite_true]
        cases policyFailure ctx w k <;> simp
  obtain ⟨r, hg⟩ := hg
  unfold step
  rw [hg]

/-! ## A concrete run, used for non-vacuity and for the `/v1/` counterexamples -/

/-- Ideal primitives: the id is the body, a signature is the pair it signs, one URL has an
origin. -/
def toy : Crypto Nat (Body Nat) (Nat × Body Nat) where
  hash b := b
  verify k i s := decide (s = (k, i))
  originOf u :=
    if u = "wss://relay.example.net/" then some ⟨"wss", "relay.example.net", 443⟩ else none

def toyCtx (v : Profile) : Ctx where
  profile := v
  relayUrl := "wss://relay.example.net/"
  served := [⟨"wss", "relay.example.net", 443⟩]
  challenge := "c"
  host := "h"
  port := 22
  authSkew := 600
  authTimeout := 30
  dialTimeout := 15

def toyAddr : Addr := .v4 ⟨ip 8 8 8 8, by decide⟩

/-- A world at time `now` with one pass for key 7, expiring at 1000. -/
def toyWorld (now : Nat) : World Nat where
  now := now
  passes := fun k => if k = 7 then some ⟨1000, false, false, ["h"]⟩ else none
  policy := openPolicy
  answers := fun _ => [toyAddr]
  paceFree := fun _ _ _ => true

def toyEvent (v : Profile) : Event Nat (Body Nat) (Nat × Body Nat) :=
  let b := clientBody 7 0 ⟨"c", (toyCtx v).relayUrl⟩ "h" 22
  ⟨b, b, (7, b)⟩

/-- AUTH, dial, OK all complete in both profiles, so the safety theorems are not vacuous. -/
theorem open_is_reachable (v : Profile) :
    ∃ ins outs, Reach toy (toyCtx v) 0 ⟨.opened 7 toyAddr, 0⟩ ins outs := by
  have e0 : step toy (toyCtx v) (toyWorld 0) ⟨.awaiting, 0⟩ (.auth (toyEvent v)) =
      (⟨.checking (toyEvent v), 0⟩, []) := by cases v <;> rfl
  have e1 : step toy (toyCtx v) (toyWorld 0) ⟨.checking (toyEvent v), 0⟩ .checked =
      (⟨.admitted 7 toyAddr [toyAddr], 0⟩, []) := by cases v <;> rfl
  have e2 : step toy (toyCtx v) (toyWorld 0) ⟨.admitted 7 toyAddr [toyAddr], 0⟩ .startDial =
      (⟨.dialing 7 toyAddr, 0⟩, [.dial toyAddr]) := by cases v <;> rfl
  have e3 : step toy (toyCtx v) (toyWorld 0) ⟨.dialing 7 toyAddr, 0⟩ .dialUp =
      (⟨.opened 7 toyAddr, 0⟩, [.ok]) := by cases v <;> rfl
  have r0 := Reach.step (toyWorld 0) (.auth (toyEvent v)) (Reach.start (C := toy)
    (ctx := toyCtx v) (t0 := 0))
  rw [e0] at r0
  have r1 := Reach.step (toyWorld 0) .checked r0
  rw [e1] at r1
  have r2 := Reach.step (toyWorld 0) .startDial r1
  rw [e2] at r2
  have r3 := Reach.step (toyWorld 0) .dialUp r2
  rw [e3] at r3
  exact ⟨_, _, r3⟩

/-- The options matter: each one alone (an excluded public range, a stale environment inventory, an
uncovered port, an uncovered family) refuses under `/v2/` the AUTH that `/v1/` admits in the same
world. -/
theorem options_refuse_under_v2_only :
    ∀ p ∈ [{ openPolicy with env4 := [⟨ip 8 8 8 0, 8⟩] }, { openPolicy with envCurrent := false },
        { openPolicy with coversPort := (· == 443) }, { openPolicy with covers4 := false }],
      check toy { toyWorld 0 with policy := p } (toyCtx .v1) (toyEvent .v1) = .ok toyAddr ∧
      check toy { toyWorld 0 with policy := p } (toyCtx .v2) (toyEvent .v2) = .error .address := by
  intro p hp
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hp
  rcases hp with rfl | rfl | rfl | rfl <;> exact ⟨rfl, rfl⟩

/-- Finding A-11: under `/v1/` a connection opened before expiry forwards bytes at every later time,
however long ago the pass ran out, as `PAS-9` now says it may. -/
theorem v1_forwards_after_expiry (bytes : List UInt8) (later : Nat) (_past : 1000 ≤ later) :
    ∃ c ins outs, Reach toy (toyCtx .v1) 0 c ins outs ∧
      Action.toTcp bytes ∈ (step toy (toyCtx .v1) (toyWorld later) c (.binary bytes)).2 := by
  obtain ⟨ins, outs, h⟩ := open_is_reachable .v1
  refine ⟨_, ins, outs, h, ?_⟩
  have : step toy (toyCtx .v1) (toyWorld later) ⟨.opened 7 toyAddr, 0⟩ (.binary bytes) =
      (⟨.opened 7 toyAddr, 0⟩, [.toTcp bytes]) := rfl
  rw [this]
  exact List.mem_singleton.mpr rfl

/-- Finding A-15: `/v1/` demands no AUTH deadline, so a relay that does not use `WIR-13`'s allowance
holds a silent connection at every later time. -/
theorem v1_unauthenticated_occupancy_unbounded (later : Nat) :
    (step toy (toyCtx .v1) (toyWorld later) ⟨.awaiting, 0⟩ .tick).1.phase = .awaiting := rfl

/-- Bytes forwarded in either direction. -/
def forwarded : List Action → Nat
  | [] => 0
  | .toTcp b :: r => b.length + forwarded r
  | .toClient b :: r => b.length + forwarded r
  | _ :: r => forwarded r

/-- Finding A-10, `PAS-8`: "no rule here meters or caps the bytes it carries". In either profile, one
pass and one dial forward any number of bytes, at one instant, under every rule of the set. -/
theorem pass_does_not_bound_bytes (v : Profile) (n : Nat) :
    ∃ c ins outs, Reach toy (toyCtx v) 0 c ins outs ∧ n ≤ forwarded outs ∧ dials outs ≤ 1 := by
  obtain ⟨ins, outs, h⟩ := open_is_reachable v
  have r := Reach.step (toyWorld 0) (.binary (List.replicate n 0)) h
  refine ⟨_, _, _, r, ?_, (at_most_one_dial_and_ok _ _ _ _ _ _ r).1⟩
  have : (step toy (toyCtx v) (toyWorld 0) ⟨.opened 7 toyAddr, 0⟩
      (.binary (List.replicate n 0))).2 = [.toTcp (List.replicate n 0)] := by cases v <;> rfl
  rw [this]
  simp [forwarded]

/-- Finding A-10, `PAS-8`: "or the connections it holds open". While the pass stands, an open
connection with nothing to say is kept, however much time has passed. -/
theorem quiet_open_connection_kept (C : Crypto Key Id Sig) (ctx : Ctx) (w : World Key) (k : Key)
    (a : Addr) (since : Nat) (stands : policyFailure ctx w k = none) :
    step C ctx w ⟨.opened k a, since⟩ .tick = (⟨.opened k a, since⟩, []) := by
  cases hp : ctx.profile <;>
    simp [step, gate, Phase.key?, stands, deadlineFailure, hp, handle, nextSince]

end RelayFormal.Session
