import RelayFormal.Session

/-!
# Origin binding: WIR-4, WIR-5, WIR-6 check 1 (finding A-08)

A hostile relay opens a connection to an honest relay, shows that relay's challenge frame to a
holder's client that dialed the hostile relay, and passes the answer on. The honest relay's checks
cannot stop this alone (`v1_legacy_client_remains_vulnerable`); the client's comparison does.

The theorems quantify over the event the honest relay receives, so the attacker may alter, combine
or invent events, not only forward them. A hostile relay is one whose URL has no origin the honest
relay serves; TLS, which keeps it from answering for the honest origin, is outside the model.
-/

namespace RelayFormal.OriginBinding

open RelayFormal.Auth RelayFormal.Session RelayFormal.Destination

variable {Key Id Sig : Type} [DecidableEq Id]

/-! ## The client -/

/-- What `WIR-5` makes true of an AUTH body, for any client that dialed `dialed` and was shown `ch`.
Under `/v1/` the client may write any URL with the dialed origin. -/
structure FollowsWir5 (C : Crypto Key Id Sig) (p : Profile) (dialed : String) (ch : Challenge)
    (b : Body Key) : Prop where
  compared : clientMayAnswer C p dialed ch = true
  relayTag : ∀ t ∈ b.tags, t.head? = some "relay" → ∃ u, t = ["relay", u] ∧
    match p with
    | .v1 => sameOrigin C u dialed = true
    | .v2 => u = ch.relay
  challengeTag : named "challenge" b.tags = [["challenge", ch.challenge]]

omit [DecidableEq Id] in
/-- The client of `Auth.lean` is one such client. -/
theorem clientAnswer_follows_wir5 (C : Crypto Key Id Sig) (sign : Key → Id → Sig) (p : Profile)
    (dialed : String) (k : Key) (now : Nat) (ch : Challenge) (host : String) (port : Nat)
    (ev : Event Key Id Sig) (answered : clientAnswer C sign p dialed k now ch host port = some ev) :
    FollowsWir5 C p dialed ch ev.body := by
  unfold clientAnswer at answered
  split at answered
  · next may =>
    cases answered
    refine ⟨may, ?_, by simp [clientBody, named]⟩
    intro t ht hh
    simp only [clientBody, List.mem_cons, List.not_mem_nil, or_false] at ht
    rcases ht with rfl | rfl | rfl
    · refine ⟨_, rfl, ?_⟩
      cases p
      · exact may
      · rfl
    · simp at hh
    · simp at hh
  · cases answered

omit [DecidableEq Id] in
/-- **`WIR-5` under `/v1/`.** Shown a frame for any other origin, an updated client signs nothing;
and whatever it does sign names only the origin it dialed. -/
theorem v1_updated_client_never_signs_cross_relay (C : Crypto Key Id Sig) (sign : Key → Id → Sig)
    (dialed : String) (k : Key) (now : Nat) (ch : Challenge) (host : String) (port : Nat) :
    (sameOrigin C ch.relay dialed = false →
      clientAnswer C sign .v1 dialed k now ch host port = none) ∧
    ∀ ev, clientAnswer C sign .v1 dialed k now ch host port = some ev →
      ∃ o, C.originOf dialed = some o ∧ C.originOf ch.relay = some o ∧
        ∀ t ∈ ev.body.tags, t.head? = some "relay" →
          ∃ u, t = ["relay", u] ∧ C.originOf u = some o := by
  refine ⟨fun h => by simp [clientAnswer, clientMayAnswer, h], fun ev h => ?_⟩
  have f := clientAnswer_follows_wir5 C sign .v1 dialed k now ch host port ev h
  obtain ⟨o, hc, hd⟩ := (sameOrigin_iff C _ _).mp f.compared
  refine ⟨o, hd, hc, fun t ht hh => ?_⟩
  obtain ⟨u, rfl, hu⟩ := f.relayTag t ht hh
  obtain ⟨o', hu, hd'⟩ := (sameOrigin_iff C _ _).mp hu
  rw [hd] at hd'
  exact ⟨u, rfl, by rw [hu, hd']⟩

/-! ## The honest relay -/

/-- **`WIR-6` check 1 under `/v1/`.** An AUTH none of whose `relay` tags has an origin the relay
serves fails as `auth`, whatever the pass, and the connection closes with 1008 and no dial. -/
theorem v1_honest_relay_rejects_foreign_origin (C : Crypto Key Id Sig) (c : Ctx)
    (hv : c.profile = .v1) (ev : Event Key Id Sig)
    (foreign : ∀ u rest, ("relay" :: u :: rest) ∈ ev.body.tags →
      ∀ o ∈ c.served, C.originOf u ≠ some o) :
    (∀ now, authOk C c now ev = false) ∧
    ∀ w : World Key, check C w c ev = .error .auth ∧
      handle C c w .awaiting (.auth ev) = (.closed, [.refuse .auth, .close 1008]) := by
  have key : ∀ now, authOk C c now ev = false := by
    intro now
    cases h : authOk C c now ev with
    | false => rfl
    | true =>
      have hr := (accepted_auth_binds C c now ev h).2.1
      simp only [RelayNamed, hv] at hr
      obtain ⟨u, rest, ht, hu⟩ := hr
      obtain ⟨o, ho, hu⟩ := (originIn_iff C _ _).mp hu
      exact absurd hu (foreign u rest ht o ho)
  refine ⟨key, fun w => ?_⟩
  have hc := auth_failure_reveals_nothing C w c ev (key w.now)
  exact ⟨hc, by simp [handle, hc, Reason.code]⟩

/-- If an honest relay accepts what a `WIR-5` client signed, that client dialed this relay and was
shown this connection's challenge. The two sides may even be in different profiles. -/
theorem accepted_body_was_for_this_relay (C : Crypto Key Id Sig) (c : Ctx)
    (self : c.profile = .v2 → c.NamesItself C) (now : Nat) (ev : Event Key Id Sig)
    (h : authOk C c now ev = true) (p : Profile) (dialed : String) (ch : Challenge)
    (f : FollowsWir5 C p dialed ch ev.body) :
    originIn C c.served dialed = true ∧ ch.challenge = c.challenge := by
  obtain ⟨_, hr, hc, _⟩ := accepted_auth_binds C c now ev h
  refine ⟨?_, by simpa [f.challengeTag, Ctx.challengeTag] using hc⟩
  -- the accepted URL and its served origin
  have ⟨u, rest, ht, hu⟩ : ∃ u rest, ("relay" :: u :: rest) ∈ ev.body.tags ∧
      originIn C c.served u = true := by
    cases hp : c.profile with
    | v1 => simpa only [RelayNamed, hp] using hr
    | v2 =>
      simp only [RelayNamed, hp] at hr
      have : c.relayTag ∈ named "relay" ev.body.tags := by simp [hr]
      exact ⟨c.relayUrl, [], (List.mem_filter.mp this).1, self hp⟩
  obtain ⟨u', he, hn⟩ := f.relayTag _ ht rfl
  obtain rfl : u = u' := (List.cons.inj (List.cons.inj he).2).1
  have hcmp := f.compared
  cases p with
  | v1 =>
    obtain ⟨o, ho, hu⟩ := (originIn_iff C _ _).mp hu
    obtain ⟨o', hu', hd⟩ := (sameOrigin_iff C _ _).mp hn
    rw [hu] at hu'
    exact (originIn_iff C _ _).mpr ⟨o, ho, by rw [hd, hu']⟩
  | v2 =>
    simp only [clientMayAnswer, beq_iff_eq] at hcmp
    simp only at hn
    rw [← hcmp, ← hn]
    exact hu

/-! ## Both together -/

/-- A key used only as `WIR-5` allows. `ran p dialed ch` says a client holding `k` dialed `dialed`
and was shown `ch`. A signature that verifies for `k` is over the id of a body the holder signed,
and every AUTH (`kind` 22242) among those came from one of these runs. -/
def CompliantHolder (C : Crypto Key Id Sig) (k : Key)
    (ran : Profile → String → Challenge → Prop) : Prop :=
  ∀ i s, C.verify k i s = true → ∃ b, C.hash b = i ∧
    (b.kind = 22242 → ∃ p dialed ch, ran p dialed ch ∧ FollowsWir5 C p dialed ch b)

/-- An AUTH that an honest relay accepts for a compliant holder's key answers a connection which
that holder's own client opened to this relay, or exhibits a hash collision. -/
theorem accepted_auth_came_from_holders_connection (C : Crypto Key Id Sig) (k : Key)
    (ran : Profile → String → Challenge → Prop) (holder : CompliantHolder C k ran) (c : Ctx)
    (self : c.profile = .v2 → c.NamesItself C) (now : Nat) (ev : Event Key Id Sig)
    (key : ev.body.pubkey = k) (h : authOk C c now ev = true) :
    (∃ p dialed ch, ran p dialed ch ∧ originIn C c.served dialed = true ∧
      ch.challenge = c.challenge) ∨ Collision C := by
  obtain ⟨hk, _, _, _, _, _, _, hv⟩ := accepted_auth_binds C c now ev h
  rw [key] at hv
  obtain ⟨b, hb, client⟩ := holder _ _ hv
  by_cases he : b = ev.body
  · subst he
    obtain ⟨p, dialed, ch, hran, f⟩ := client hk
    have ⟨h1, h2⟩ := accepted_body_was_for_this_relay C c self now ev h p dialed ch f
    exact .inl ⟨p, dialed, ch, hran, h1, h2⟩
  · exact .inr ⟨b, ev.body, he, hb⟩

/-- **No cross-relay theft under `/v1/`.** Suppose this connection's challenge was shown to the
holder's clients only on connections to URLs the honest relay does not serve, which is what a relay
in the middle achieves. Then no event at all, built by anyone from anything, authenticates as the
holder here, and no such connection ever dials or opens. -/
theorem v1_no_cross_relay_theft (C : Crypto Key Id Sig) (k : Key)
    (ran : Profile → String → Challenge → Prop) (holder : CompliantHolder C k ran) (c : Ctx)
    (hv : c.profile = .v1)
    (stolen : ∀ p dialed ch, ran p dialed ch → ch.challenge = c.challenge →
      originIn C c.served dialed = false) :
    ((∀ now ev, ev.body.pubkey = k → authOk C c now ev = false) ∧
      ∀ t0 conn ins outs, Reach C c t0 conn ins outs → conn.phase.key? ≠ some k) ∨
    Collision C := by
  by_cases col : Collision C
  · exact .inr col
  · have reject : ∀ now ev, ev.body.pubkey = k → authOk C c now ev = false := by
      intro now ev key
      cases h : authOk C c now ev with
      | false => rfl
      | true =>
        rcases accepted_auth_came_from_holders_connection C k ran holder c (by simp [hv]) now ev
          key h with ⟨p, dialed, ch, hran, hserved, hch⟩ | h
        · rw [stolen p dialed ch hran hch] at hserved
          cases hserved
        · exact absurd h col
    refine .inl ⟨reject, fun t0 conn ins outs hreach hkey => ?_⟩
    have inv := reach_inv C c t0 conn ins outs hreach
    have : ∃ a, Accepted C c ins k a := by
      cases hp : conn.phase <;> simp only [hp, Phase.key?, Option.some.injEq, reduceCtorEq] at hkey
      all_goals
        subst hkey
        simp only [hp, Session.Inv] at inv
        exact ⟨_, inv.1⟩
    obtain ⟨a, w, ev, _, hc, key⟩ := this
    have := ((check_ok_iff C w c ev a).mp hc).1
    rw [reject w.now ev key] at this
    cases this

/-! ## The client that does not compare -/

/-- A client from before `/v1/`'s comparison was stated: it signs whatever frame it is sent, and the
URL it dialed plays no part. -/
def legacyClientAnswer (C : Crypto Key Id Sig) (sign : Key → Id → Sig) (_dialed : String) (k : Key)
    (now : Nat) (ch : Challenge) (host : String) (port : Nat) : Event Key Id Sig :=
  let b := clientBody k now ch host port
  ⟨b, C.hash b, sign k (C.hash b)⟩

/-- **The residual exposure.** A hostile relay shows the honest relay's frame to a client that dialed
the hostile one. The updated client sends nothing. The legacy client's answer is accepted by the
honest relay on the hostile relay's connection, and it is the very event an updated client sends
after dialing the honest relay itself, so no check on the event can refuse one and keep the other. -/
theorem v1_legacy_client_remains_vulnerable (C : Crypto Key Id Sig) (sign : Key → Id → Sig)
    (correct : ∀ k i, C.verify k i (sign k i) = true) (honest : Ctx) (hv : honest.profile = .v1)
    (self : honest.NamesItself C) (hostile : String)
    (foreign : originIn C honest.served hostile = false) (k : Key) (now : Nat) :
    let frame : Challenge := ⟨honest.challenge, honest.relayUrl⟩
    let stolen := legacyClientAnswer C sign hostile k now frame honest.host honest.port
    clientAnswer C sign .v1 hostile k now frame honest.host honest.port = none ∧
    stolen.body.pubkey = k ∧ authOk C honest now stolen = true ∧
    clientAnswer C sign .v1 honest.relayUrl k now frame honest.host honest.port = some stolen := by
  intro frame stolen
  obtain ⟨ev, h1, h2, h3⟩ := honest_auth_accepted C sign correct honest self k now
  rw [hv] at h1
  have hev : ev = stolen := by
    unfold clientAnswer at h1
    split at h1
    · cases h1; rfl
    · cases h1
  subst hev
  refine ⟨(v1_updated_client_never_signs_cross_relay C sign hostile k now frame _ _).1 ?_,
    h2, h3, h1⟩
  cases hs : sameOrigin C frame.relay hostile with
  | false => rfl
  | true =>
    obtain ⟨o, hr, hh⟩ := (sameOrigin_iff C _ _).mp hs
    obtain ⟨o', ho, hr'⟩ := (originIn_iff C _ _).mp self
    have : o = o' := by simpa [frame, hr] using hr'
    rw [(originIn_iff C _ _).mpr ⟨o', ho, this ▸ hh⟩] at foreign
    cases foreign

/-! ## Non-vacuity and the published vectors -/

/-- `CompliantHolder` can be met by a holder whose AUTH an honest relay does accept, with no
collision to hide behind. -/
theorem compliant_holder_can_connect :
    ∃ (C : Crypto Nat (Body Nat) Unit) (ran : Profile → String → Challenge → Prop) (c : Ctx)
      (ev : Event Nat (Body Nat) Unit), c.profile = .v1 ∧ CompliantHolder C 7 ran ∧
      ev.body.pubkey = 7 ∧ authOk C c 0 ev = true ∧ ¬ Collision C := by
  let c := toyCtx .v1
  let ch : Challenge := ⟨c.challenge, c.relayUrl⟩
  let b : Body Nat := clientBody 7 0 ch c.host c.port
  let C : Crypto Nat (Body Nat) Unit := ⟨id, fun _ i _ => decide (i = b), toy.originOf⟩
  refine ⟨C, fun p d x => p = .v1 ∧ d = c.relayUrl ∧ x = ch, c, ⟨b, b, ()⟩, rfl, ?_, rfl, ?_, ?_⟩
  · intro i s h
    have : i = b := by simpa [C] using h
    subst this
    exact ⟨b, rfl, fun _ => ⟨.v1, c.relayUrl, ch, ⟨rfl, rfl, rfl⟩,
      clientAnswer_follows_wir5 C (fun _ _ => ()) .v1 c.relayUrl 7 0 ch c.host c.port ⟨b, b, ()⟩ rfl⟩⟩
  · simp [authOk, shapeOk, signatureOk, withinSkew, named, namesServed, originIn, C, c, b, ch, toyCtx,
      toy, clientBody, Ctx.challengeTag, Ctx.destinationTag]
  · rintro ⟨x, y, hne, h⟩
    exact hne h

/-- The origins of the URLs in `fixtures/refusals/relayed-challenge.json` and
`fixtures/wire/v2/alternate-auth.json`, transcribed by hand. -/
def fixtureOrigin (u : String) : Option Origin :=
  if u = "wss://relay.example.net/" then some ⟨"wss", "relay.example.net", 443⟩
  else if u = "wss://hostile.example.org/" then some ⟨"wss", "hostile.example.org", 443⟩
  else if u = "wss://relay.example.net.hostile.example.org/" then
    some ⟨"wss", "relay.example.net.hostile.example.org", 443⟩
  else if u = "wss://relay.example.net:8443/" then some ⟨"wss", "relay.example.net", 8443⟩
  else if u = "wss://relay-alt.example.net:8443/" then
    some ⟨"wss", "relay-alt.example.net", 8443⟩
  else none

omit [DecidableEq Id] in
/-- `CNF-3`: the client refuses the relayed frame on each listed base and answers it on the frame's
own, and a relay serving only that origin does not serve the alternate one. -/
theorem relayed_challenge_fixture (C : Crypto Key Id Sig) (h : C.originOf = fixtureOrigin) :
    let frame : Challenge :=
      ⟨"c2VydmVyLWNoYWxsZW5nZS0zMi1ieXRlcy0wMDAwMDE", "wss://relay.example.net/"⟩
    (∀ dialed ∈ ["wss://hostile.example.org/", "wss://relay.example.net.hostile.example.org/",
      "wss://relay.example.net:8443/"], clientMayAnswer C .v1 dialed frame = false) ∧
    clientMayAnswer C .v1 "wss://relay.example.net/" frame = true ∧
    originIn C [⟨"wss", "relay.example.net", 443⟩] "wss://relay-alt.example.net:8443/" = false := by
  simp only [clientMayAnswer, sameOrigin, originIn, h]
  decide

end RelayFormal.OriginBinding
