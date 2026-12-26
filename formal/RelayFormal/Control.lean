import RelayFormal.Auth

/-!
# Control events: WIR-16, WIR-20

A relay key signs `kind` 22242 for two purposes: the AUTH of a connection (`WIR-5`) and the control
events that buy, record and revoke (`WIR-16`). These theorems keep the two apart, whoever sends which
event where. Neither direction needs a collision clause: they are about the event itself, before any
hash or signature.
-/

namespace RelayFormal.Auth

/-- The fixed `challenge` text of a control event. -/
def controlChallenge : String := "pass-control-v1"

inductive ControlOp where
  | status
  | buy (terms : String)
  | record (host : String)
  | revoke

def ControlOp.tag : ControlOp → Tag
  | .status => ["pass", "status"]
  | .buy terms => ["pass", "buy", terms]
  | .record host => ["pass", "record", host]
  | .revoke => ["pass", "revoke"]

variable {Key Id Sig : Type}

/-- The body a holder signs for an operation at the relay whose public base URL is `url`. -/
def controlBody (k : Key) (now : Nat) (url : String) (op : ControlOp) : Body Key :=
  { pubkey := k, createdAt := now, kind := 22242, content := ""
    tags := [["relay", url], ["challenge", controlChallenge], op.tag] }

/-- What sets a control event apart from an AUTH: the fixed challenge, and no `destination`. -/
def IsControl (b : Body Key) : Prop :=
  named "challenge" b.tags = [["challenge", controlChallenge]] ∧ named "destination" b.tags = []

theorem controlBody_isControl (k : Key) (now : Nat) (url : String) (op : ControlOp) :
    IsControl (controlBody k now url op) := by
  cases op <;> simp [IsControl, controlBody, named, ControlOp.tag]

/-- The relay's check of a control event (`WIR-16`), for its public base URL `url`: exactly three tags,
one of each name. The operation inside the `pass` tag is not looked at here. -/
def controlOk [DecidableEq Id] (C : Crypto Key Id Sig) (url : String) (skew now : Nat)
    (ev : Event Key Id Sig) : Bool :=
  decide (ev.body.kind = 22242) && decide (ev.body.content = "") &&
  decide (ev.body.tags.length = 3) && (named "relay" ev.body.tags == [["relay", url]]) &&
  (named "challenge" ev.body.tags == [["challenge", controlChallenge]]) &&
  decide ((named "pass" ev.body.tags).length = 1) && withinSkew skew now ev.body.createdAt &&
  decide (ev.id = C.hash ev.body) && C.verify ev.body.pubkey ev.id ev.sig

/-- Tags of four different names are at least as many as counted by name. -/
theorem four_names_fit (tags : List Tag) :
    (named "relay" tags).length + (named "challenge" tags).length + (named "pass" tags).length +
      (named "destination" tags).length ≤ tags.length := by
  induction tags with
  | nil => simp [named]
  | cons t rest ih =>
    simp only [named, List.filter_cons] at ih ⊢
    by_cases h1 : t.head? = some "relay"
    · simp [h1]; omega
    · by_cases h2 : t.head? = some "challenge"
      · simp [h2]; omega
      · by_cases h3 : t.head? = some "pass"
        · simp [h3]; omega
        · by_cases h4 : t.head? = some "destination"
          · simp [h4]; omega
          · simp [h1, h2, h3, h4]; omega

/-- Whatever the control check accepts is a control event for that relay. -/
theorem accepted_control_binds [DecidableEq Id] (C : Crypto Key Id Sig) (url : String)
    (skew now : Nat) (ev : Event Key Id Sig) (h : controlOk C url skew now ev = true) :
    IsControl ev.body ∧ named "relay" ev.body.tags = [["relay", url]] := by
  simp only [controlOk, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
  obtain ⟨⟨⟨⟨⟨⟨⟨⟨_, _⟩, len⟩, relay⟩, challenge⟩, pass⟩, _⟩, _⟩, _⟩ := h
  refine ⟨⟨challenge, ?_⟩, relay⟩
  have := four_names_fit ev.body.tags
  rw [relay, challenge, pass, len] at this
  exact List.length_eq_zero_iff.mp (by simp at this; omega)

/-- **No control event authenticates a connection**, in either profile, on any connection of any relay,
at any time, even one whose challenge were the control text. -/
theorem control_event_never_authenticates [DecidableEq Id] (C : Crypto Key Id Sig) (c : Ctx)
    (now : Nat) (ev : Event Key Id Sig) (control : IsControl ev.body) :
    authOk C c now ev = false := by
  cases h : authOk C c now ev with
  | false => rfl
  | true =>
    have hd := (accepted_auth_binds C c now ev h).2.2.2.1
    rw [control.2] at hd
    cases hd

/-- The challenge separates them on its own too: a `WIR-4` challenge is 43 characters long, the control
text is not, so an event that carries the control text is refused whatever else it carries. -/
theorem control_text_never_authenticates [DecidableEq Id] (C : Crypto Key Id Sig) (c : Ctx)
    (wir4 : c.challenge.length = 43) (now : Nat) (ev : Event Key Id Sig)
    (carries : (["challenge", controlChallenge] : Tag) ∈ ev.body.tags) :
    authOk C c now ev = false := by
  refine mismatched_challenge_rejected C c now ev controlChallenge (fun h => ?_) carries
  rw [← h] at wir4
  exact absurd wir4 (by decide)

/-- **No AUTH is a control event.** Neither one a relay accepts, nor one a client signs in answer to any
challenge frame, a frame that carries the control text included. -/
theorem auth_never_controls [DecidableEq Id] (C : Crypto Key Id Sig) (url : String)
    (skew now : Nat) (ev : Event Key Id Sig)
    (auth : (∃ c at_, authOk C c at_ ev = true) ∨
      ∃ k at_ ch host port, ev.body = clientBody k at_ ch host port) :
    controlOk C url skew now ev = false := by
  cases h : controlOk C url skew now ev with
  | false => rfl
  | true =>
    have control := (accepted_control_binds C url skew now ev h).1
    rcases auth with ⟨c, at_, ha⟩ | ⟨k, at_, ch, host, port, hb⟩
    · rw [control_event_never_authenticates C c at_ ev control] at ha
      cases ha
    · have := control.2
      simp [hb, clientBody, named] at this

/-- A control event accepted at one public base URL is refused at every other. -/
theorem control_event_useless_elsewhere [DecidableEq Id] (C : Crypto Key Id Sig)
    (url other : String) (ne : other ≠ url) (skew skew' now now' : Nat) (ev : Event Key Id Sig)
    (h : controlOk C url skew now ev = true) : controlOk C other skew' now' ev = false := by
  cases h' : controlOk C other skew' now' ev with
  | false => rfl
  | true =>
    have h1 := (accepted_control_binds C url skew now ev h).2
    have h2 := (accepted_control_binds C other skew' now' ev h').2
    rw [h1] at h2
    simp at h2
    exact absurd h2.symm ne

/-- The check is satisfiable: every operation, signed as `WIR-16` says, is accepted. -/
theorem honest_control_accepted [DecidableEq Id] (C : Crypto Key Id Sig) (sign : Key → Id → Sig)
    (correct : ∀ k i, C.verify k i (sign k i) = true) (k : Key) (now skew : Nat) (url : String)
    (op : ControlOp) :
    let b := controlBody k now url op
    controlOk C url skew now ⟨b, C.hash b, sign k (C.hash b)⟩ = true := by
  cases op <;>
    simp [controlOk, controlBody, named, ControlOp.tag, withinSkew, correct, controlChallenge]

end RelayFormal.Auth
