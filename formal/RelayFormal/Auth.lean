/-!
# The AUTH frame: WIR-4, WIR-5, WIR-6 checks 1 and 2, WIR-9

SHA-256, BIP-340 and URL parsing are parameters, not axioms. Results that depend on collision
resistance are stated as "rejected, or these two bodies collide" and name the two bodies. "Some
collision exists" would prove nothing: a hash of fixed length always has one. Results that depend
on unforgeability take the set of bodies the key holder really signed as an explicit hypothesis.
-/

namespace RelayFormal.Auth

/-- The two wire profiles (`WIR-3`). -/
inductive Profile where
  | v1 | v2
deriving DecidableEq, Repr

abbrev Tag := List String

/-- The five signed fields of a NIP-01 event. -/
structure Body (Key : Type) where
  pubkey : Key
  createdAt : Nat
  kind : Nat
  tags : List Tag
  content : String
deriving DecidableEq

/-- An event as received: `id` is whatever the sender wrote, not yet known to be the hash. -/
structure Event (Key Id Sig : Type) where
  body : Body Key
  id : Id
  sig : Sig

/-- A URL origin as `WIR-5` compares them: scheme, host and effective port. -/
structure Origin where
  scheme : String
  host : String
  port : Nat
deriving DecidableEq, Repr

/-- The functions the model takes as given: `hash` is the NIP-01 id, `verify` is BIP-340
verification, `originOf` is WHATWG URL parsing down to the origin, `none` when there is none. -/
structure Crypto (Key Id Sig : Type) where
  hash : Body Key → Id
  verify : Key → Id → Sig → Bool
  originOf : String → Option Origin

/-- These two bodies are different and have one id. -/
def Collides {Key Id Sig : Type} (C : Crypto Key Id Sig) (a b : Body Key) : Prop :=
  a ≠ b ∧ C.hash a = C.hash b

/-- What the relay fixed for one connection before AUTH arrives. -/
structure Ctx where
  profile : Profile
  /-- The public base URL this connection was opened under (`WIR-4`). -/
  relayUrl : String
  /-- Every origin this relay serves (`WIR-6` check 1 under `/v1/`). -/
  served : List Origin
  /-- This connection's challenge. -/
  challenge : String
  /-- The parsed URL path (`WIR-1`). -/
  host : String
  port : Nat
  /-- `relay.auth_skew`, `relay.auth_timeout`, `relay.dial_timeout`. -/
  authSkew : Nat
  authTimeout : Nat
  dialTimeout : Nat
deriving DecidableEq

def Ctx.relayTag (c : Ctx) : Tag := ["relay", c.relayUrl]
def Ctx.challengeTag (c : Ctx) : Tag := ["challenge", c.challenge]
def Ctx.destinationTag (c : Ctx) : Tag := ["destination", c.host, toString c.port]

/-- All tags with a given name. -/
def named (name : String) (tags : List Tag) : List Tag :=
  tags.filter (fun t => t.head? == some name)

/-- `created_at` within `auth_skew` of the relay's clock, on either side. -/
def withinSkew (skew now t : Nat) : Bool := decide (now ≤ t + skew) && decide (t ≤ now + skew)

/-- The URL has one of these origins. A URL without an origin has none of them. -/
def originIn {Key Id Sig : Type} (C : Crypto Key Id Sig) (os : List Origin) (u : String) : Bool :=
  match C.originOf u with
  | some o => os.contains o
  | none => false

/-- A `relay` tag whose URL has an origin this relay serves. -/
def namesServed {Key Id Sig : Type} (C : Crypto Key Id Sig) (c : Ctx) : Tag → Bool
  | name :: u :: _ => name == "relay" && originIn C c.served u
  | _ => false

/-- `WIR-6` check 1. Exactly one `relay` tag: under `/v2/` it equals the connection's own URL, under
`/v1/` it names any origin the relay serves. -/
def shapeOk {Key Id Sig : Type} (C : Crypto Key Id Sig) (c : Ctx) (now : Nat) (b : Body Key) :
    Bool :=
  decide (b.kind = 22242) &&
  (match c.profile with
    | .v1 => match named "relay" b.tags with
      | [t] => namesServed C c t
      | _ => false
    | .v2 => named "relay" b.tags == [c.relayTag]) &&
  withinSkew c.authSkew now b.createdAt &&
  (named "destination" b.tags == [c.destinationTag])

variable {Key Id Sig : Type} [DecidableEq Id]

/-- `WIR-6` check 2: the id is recomputed from the received fields (finding A-07), the signature
verifies over it, and there is exactly one `challenge` tag (finding A-09). -/
def signatureOk (C : Crypto Key Id Sig) (c : Ctx) (ev : Event Key Id Sig) : Bool :=
  decide (ev.id = C.hash ev.body) && C.verify ev.body.pubkey ev.id ev.sig &&
  (named "challenge" ev.body.tags == [c.challengeTag])

/-- Checks 1 and 2 together; either failure is reason `auth`. -/
def authOk (C : Crypto Key Id Sig) (c : Ctx) (now : Nat) (ev : Event Key Id Sig) : Bool :=
  shapeOk C c now ev.body && signatureOk C c ev

/-! ## What acceptance binds -/

/-- How the accepted tags name the relay, per profile. -/
def RelayNamed (C : Crypto Key Id Sig) (c : Ctx) (tags : List Tag) : Prop :=
  match c.profile with
  | .v1 => ∃ u rest, named "relay" tags = ["relay" :: u :: rest] ∧ originIn C c.served u = true
  | .v2 => named "relay" tags = [c.relayTag]

/-- The only tag of a name is one of the tags. -/
theorem mem_of_named {name : String} {tags : List Tag} {t : Tag} (h : named name tags = [t]) :
    t ∈ tags := by
  have : t ∈ named name tags := by simp [h]
  exact (List.mem_filter.mp this).1

omit [DecidableEq Id] in
theorem namesServed_iff (C : Crypto Key Id Sig) (c : Ctx) (t : Tag) :
    namesServed C c t = true ↔
      ∃ u rest, t = "relay" :: u :: rest ∧ originIn C c.served u = true := by
  match t with
  | [] => simp [namesServed]
  | [_] => simp [namesServed]
  | name :: u :: rest =>
    simp only [namesServed, Bool.and_eq_true, beq_iff_eq, List.cons.injEq]
    constructor
    · rintro ⟨h1, h2⟩
      exact ⟨u, rest, ⟨h1, rfl, rfl⟩, h2⟩
    · rintro ⟨u', rest', ⟨h1, rfl, rfl⟩, h2⟩
      exact ⟨h1, h2⟩

/-- Everything an accepted AUTH pins down. -/
theorem accepted_auth_binds (C : Crypto Key Id Sig) (c : Ctx) (now : Nat)
    (ev : Event Key Id Sig) (h : authOk C c now ev = true) :
    ev.body.kind = 22242 ∧ RelayNamed C c ev.body.tags ∧
    named "challenge" ev.body.tags = [c.challengeTag] ∧
    named "destination" ev.body.tags = [c.destinationTag] ∧
    now ≤ ev.body.createdAt + c.authSkew ∧ ev.body.createdAt ≤ now + c.authSkew ∧
    ev.id = C.hash ev.body ∧ C.verify ev.body.pubkey (C.hash ev.body) ev.sig = true := by
  simp only [authOk, shapeOk, signatureOk, withinSkew, Bool.and_eq_true, decide_eq_true_eq,
    beq_iff_eq] at h
  obtain ⟨⟨⟨⟨hk, hr⟩, hs1, hs2⟩, hd⟩, ⟨hi, hv⟩, hc⟩ := h
  refine ⟨hk, ?_, hc, hd, hs1, hs2, hi, hi ▸ hv⟩
  unfold RelayNamed
  cases hp : c.profile with
  | v1 =>
    simp only [hp] at hr
    split at hr
    · next t ht =>
      obtain ⟨u, rest, rfl, ho⟩ := (namesServed_iff C c t).mp hr
      exact ⟨u, rest, ht, ho⟩
    · cases hr
  | v2 => simpa [hp] using hr

/-- An AUTH carrying any other challenge value is rejected. -/
theorem mismatched_challenge_rejected (C : Crypto Key Id Sig) (c : Ctx) (now : Nat)
    (ev : Event Key Id Sig) (other : String) (hne : other ≠ c.challenge)
    (carries : (["challenge", other] : Tag) ∈ ev.body.tags) : authOk C c now ev = false := by
  cases h : authOk C c now ev with
  | false => rfl
  | true =>
    have hc := (accepted_auth_binds C c now ev h).2.2.1
    have : (["challenge", other] : Tag) ∈ named "challenge" ev.body.tags :=
      List.mem_filter.mpr ⟨carries, by simp⟩
    rw [hc] at this
    simp [Ctx.challengeTag, hne] at this

/-- An AUTH signed for another host or port is rejected. -/
theorem mismatched_destination_rejected (C : Crypto Key Id Sig) (c : Ctx) (now : Nat)
    (ev : Event Key Id Sig) (host port : String) (hne : host ≠ c.host ∨ port ≠ toString c.port)
    (carries : (["destination", host, port] : Tag) ∈ ev.body.tags) :
    authOk C c now ev = false := by
  cases h : authOk C c now ev with
  | false => rfl
  | true =>
    have hd := (accepted_auth_binds C c now ev h).2.2.2.1
    have : (["destination", host, port] : Tag) ∈ named "destination" ev.body.tags :=
      List.mem_filter.mpr ⟨carries, by simp⟩
    rw [hd] at this
    simp only [Ctx.destinationTag, List.mem_singleton, List.cons.injEq, and_true, true_and] at this
    rcases hne with h | h
    · exact absurd this.1 h
    · exact absurd this.2 h

/-- An expired or future-dated AUTH is rejected. -/
theorem expired_auth_rejected (C : Crypto Key Id Sig) (c : Ctx) (now : Nat)
    (ev : Event Key Id Sig)
    (h : ev.body.createdAt + c.authSkew < now ∨ now + c.authSkew < ev.body.createdAt) :
    authOk C c now ev = false := by
  cases ha : authOk C c now ev with
  | false => rfl
  | true =>
    have := accepted_auth_binds C c now ev ha
    omega

/-! ## Replay -/

/-- **Replay immunity.** One event accepted on two connections means the connections shared a
challenge, which `WIR-4` freshness excludes. -/
theorem no_cross_session_replay (C : Crypto Key Id Sig) (session : Nat → Ctx)
    (fresh : ∀ i j, (session i).challenge = (session j).challenge → i = j)
    (ev : Event Key Id Sig) (i j now now' : Nat)
    (hi : authOk C (session i) now ev = true) (hj : authOk C (session j) now' ev = true) :
    i = j := by
  have h1 := (accepted_auth_binds C _ now ev hi).2.2.1
  have h2 := (accepted_auth_binds C _ now' ev hj).2.2.1
  rw [h1] at h2
  exact fresh i j (by simpa [Ctx.challengeTag] using h2)

/-- **Tamper evidence.** Reusing the id of an accepted AUTH with any changed field (tags,
timestamp, key, kind, content) is rejected, or the changed body collides with the accepted one. -/
theorem altered_event_rejected_or_collision (C : Crypto Key Id Sig) (c c' : Ctx) (now now' : Nat)
    (ev ev' : Event Key Id Sig) (accepted : authOk C c now ev = true)
    (same_id : ev'.id = ev.id) (altered : ev'.body ≠ ev.body) :
    authOk C c' now' ev' = false ∨ Collides C ev'.body ev.body := by
  cases h : authOk C c' now' ev' with
  | false => exact .inl rfl
  | true =>
    have h1 := (accepted_auth_binds C c now ev accepted).2.2.2.2.2.2.1
    have h2 := (accepted_auth_binds C c' now' ev' h).2.2.2.2.2.2.1
    exact .inr ⟨altered, by rw [← h2, ← h1, same_id]⟩

/-- **Key binding.** If signatures verify only for ids of bodies in `signed`, the holder signed the
accepted body itself, for this relay, challenge and destination, or signed one that collides with
it. -/
theorem accepted_auth_was_signed_by_holder (C : Crypto Key Id Sig) (signed : Key → Body Key → Prop)
    (unforgeable : ∀ k i s, C.verify k i s = true → ∃ b, signed k b ∧ C.hash b = i)
    (c : Ctx) (now : Nat) (ev : Event Key Id Sig) (h : authOk C c now ev = true) :
    (signed ev.body.pubkey ev.body ∧ c.challengeTag ∈ ev.body.tags ∧
      c.destinationTag ∈ ev.body.tags ∧ RelayNamed C c ev.body.tags) ∨
    ∃ b, signed ev.body.pubkey b ∧ Collides C b ev.body := by
  obtain ⟨_, hr, hc, hd, _, _, _, hv⟩ := accepted_auth_binds C c now ev h
  obtain ⟨b, hs, hb⟩ := unforgeable _ _ _ hv
  by_cases he : b = ev.body
  · refine .inl ⟨he ▸ hs, ?_, ?_, hr⟩
    · have : c.challengeTag ∈ named "challenge" ev.body.tags := by simp [hc]
      exact (List.mem_filter.mp this).1
    · have : c.destinationTag ∈ named "destination" ev.body.tags := by simp [hd]
      exact (List.mem_filter.mp this).1
  · exact .inr ⟨b, hs, he, hb⟩

/-! ## The honest client -/

/-- The challenge frame (`WIR-4`). -/
structure Challenge where
  challenge : String
  relay : String

/-- The body an honest client signs in answer to a challenge frame. -/
def clientBody (k : Key) (now : Nat) (ch : Challenge) (host : String) (port : Nat) : Body Key :=
  { pubkey := k, createdAt := now, kind := 22242, content := ""
    tags := [["relay", ch.relay], ["challenge", ch.challenge],
      ["destination", host, toString port]] }

/-- Two URLs with one origin. A URL without an origin matches nothing, itself included. -/
def sameOrigin (C : Crypto Key Id Sig) (a b : String) : Bool :=
  match C.originOf a, C.originOf b with
  | some x, some y => x == y
  | _, _ => false

/-- `WIR-5`'s comparison before signing: byte equality under `/v2/`, origin equality under `/v1/`. -/
def clientMayAnswer (C : Crypto Key Id Sig) (profile : Profile) (dialed : String)
    (ch : Challenge) : Bool :=
  match profile with
  | .v1 => sameOrigin C ch.relay dialed
  | .v2 => ch.relay == dialed

/-- A client that follows `WIR-5`: it compares, and on mismatch sends no AUTH. -/
def clientAnswer (C : Crypto Key Id Sig) (sign : Key → Id → Sig) (profile : Profile)
    (dialed : String) (k : Key) (now : Nat) (ch : Challenge) (host : String) (port : Nat) :
    Option (Event Key Id Sig) :=
  if clientMayAnswer C profile dialed ch then
    let b := clientBody k now ch host port
    some ⟨b, C.hash b, sign k (C.hash b)⟩
  else none

/-- `WIR-4`: the relay's own URL has an origin it serves. -/
def Ctx.NamesItself (C : Crypto Key Id Sig) (c : Ctx) : Prop :=
  originIn C c.served c.relayUrl = true

omit [DecidableEq Id] in
theorem originIn_iff (C : Crypto Key Id Sig) (os : List Origin) (u : String) :
    originIn C os u = true ↔ ∃ o ∈ os, C.originOf u = some o := by
  unfold originIn
  cases C.originOf u <;> simp

omit [DecidableEq Id] in
theorem sameOrigin_iff (C : Crypto Key Id Sig) (a b : String) :
    sameOrigin C a b = true ↔ ∃ o, C.originOf a = some o ∧ C.originOf b = some o := by
  unfold sameOrigin
  cases C.originOf a with
  | none => simp
  | some x =>
    cases C.originOf b with
    | none => simp
    | some y =>
      simp only [beq_iff_eq, Option.some.injEq]
      exact ⟨fun h => ⟨x, rfl, h.symm⟩, fun ⟨_, h1, h2⟩ => h1.trans h2.symm⟩

/-- An event built from a connection's own challenge frame is accepted: the checks are
satisfiable. -/
theorem honest_auth_accepted (C : Crypto Key Id Sig) (sign : Key → Id → Sig)
    (correct : ∀ k i, C.verify k i (sign k i) = true) (c : Ctx) (self : c.NamesItself C)
    (k : Key) (now : Nat) :
    ∃ ev, clientAnswer C sign c.profile c.relayUrl k now ⟨c.challenge, c.relayUrl⟩ c.host c.port
      = some ev ∧ ev.body.pubkey = k ∧ authOk C c now ev = true := by
  let b := clientBody k now ⟨c.challenge, c.relayUrl⟩ c.host c.port
  have may : clientMayAnswer C c.profile c.relayUrl ⟨c.challenge, c.relayUrl⟩ = true := by
    obtain ⟨o, _, ho⟩ := (originIn_iff C _ _).mp self
    cases c.profile
    · exact (sameOrigin_iff C _ _).mpr ⟨o, ho, ho⟩
    · simp [clientMayAnswer]
  refine ⟨⟨b, C.hash b, sign k (C.hash b)⟩, by simp [clientAnswer, may, b], rfl, ?_⟩
  have self : originIn C c.served c.relayUrl = true := self
  cases hp : c.profile <;>
    simp [authOk, shapeOk, signatureOk, withinSkew, named, b, clientBody, Ctx.relayTag,
      Ctx.challengeTag, Ctx.destinationTag, correct, hp, namesServed, self]

/-- `/v2/`, finding A-08: whatever frame a hostile relay sends, the honest client's answer (if any)
is rejected by every relay with a different base URL. -/
theorem v2_client_answer_useless_elsewhere (C : Crypto Key Id Sig) (sign : Key → Id → Sig)
    (honest : Ctx) (hv : honest.profile = .v2) (hostile : String) (hne : hostile ≠ honest.relayUrl)
    (k : Key) (now now' : Nat) (ch : Challenge) (host : String) (port : Nat)
    (ev : Event Key Id Sig) (answered : clientAnswer C sign .v2 hostile k now ch host port = some ev) :
    authOk C honest now' ev = false := by
  simp only [clientAnswer, clientMayAnswer, beq_iff_eq] at answered
  split at answered
  · next hd =>
    cases answered
    simp [authOk, shapeOk, hv, named, clientBody, Ctx.relayTag, hd, hne]
  · cases answered

/-! ## Two weaker relays -/

/-- A relay that verifies against the `id` as received, which `WIR-6` check 2 now forbids: "A
signature checked against the `id` as received binds none of the tags". -/
def authOkTrustingId (C : Crypto Key Id Sig) (c : Ctx) (now : Nat) (ev : Event Key Id Sig) : Bool :=
  shapeOk C c now ev.body && C.verify ev.body.pubkey ev.id ev.sig &&
    (named "challenge" ev.body.tags == [c.challengeTag])

omit [DecidableEq Id] in
/-- Finding A-07, why the rule is needed: against a relay that trusts the supplied id, one signature
by the key on anything at all authenticates that key on every connection, to every destination,
forever. -/
theorem trusting_supplied_id_is_universal_forgery (C : Crypto Key Id Sig) (k : Key) (i : Id)
    (s : Sig) (observed : C.verify k i s = true) (c : Ctx) (self : c.NamesItself C) (now : Nat) :
    ∃ ev : Event Key Id Sig, ev.body.pubkey = k ∧ ev.id = i ∧ ev.sig = s ∧
      authOkTrustingId C c now ev = true := by
  refine ⟨⟨clientBody k now ⟨c.challenge, c.relayUrl⟩ c.host c.port, i, s⟩, rfl, rfl, rfl, ?_⟩
  have self : originIn C c.served c.relayUrl = true := self
  cases hp : c.profile <;>
    simp [authOkTrustingId, shapeOk, withinSkew, named, clientBody, Ctx.relayTag,
      Ctx.challengeTag, Ctx.destinationTag, observed, hp, namesServed, self]

/-- Check 2 with "some `challenge` tag matches", which `WIR-6` now forbids: "there is exactly one
`challenge` tag and it equals this connection's challenge". -/
def authOkAnyChallenge (C : Crypto Key Id Sig) (c : Ctx) (now : Nat) (ev : Event Key Id Sig) :
    Bool :=
  shapeOk C c now ev.body && decide (ev.id = C.hash ev.body) &&
    C.verify ev.body.pubkey ev.id ev.sig && ev.body.tags.contains c.challengeTag

/-- Finding A-09, why the rule is needed: without the count a single event is accepted on two
connections with different challenges, and `WIR-9` would not follow from `WIR-6`. -/
theorem repeated_challenge_tag_replays (C : Crypto Key Id Sig) (sign : Key → Id → Sig)
    (correct : ∀ k i, C.verify k i (sign k i) = true) (c : Ctx) (self : c.NamesItself C)
    (other : String) (k : Key) (now : Nat) :
    ∃ ev, authOkAnyChallenge C c now ev = true ∧
      authOkAnyChallenge C { c with challenge := other } now ev = true := by
  let b : Body Key :=
    { pubkey := k, createdAt := now, kind := 22242, content := ""
      tags := [c.relayTag, c.challengeTag, ["challenge", other], c.destinationTag] }
  have self : originIn C c.served c.relayUrl = true := self
  refine ⟨⟨b, C.hash b, sign k (C.hash b)⟩, ?_, ?_⟩ <;> cases hp : c.profile <;>
    simp [authOkAnyChallenge, shapeOk, withinSkew, named, b, Ctx.relayTag, Ctx.challengeTag,
      Ctx.destinationTag, correct, hp, namesServed, self]

end RelayFormal.Auth
