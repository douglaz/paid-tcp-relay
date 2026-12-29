/-!
# Destination policy: DST-2, DST-4, DST-5, DST-6

Addresses are naturals below `2^32` / `2^128`, prefixes are `(base, host bits)` pairs, and the
admission predicate is executable. The classes a relay must refuse are written a second time in
octet form (`Class4.Mem`) so that the table is checked against something other than itself.
-/

namespace RelayFormal.Destination

/-! ## Addresses and prefixes -/

/-- An IPv4 address. -/
structure V4 where
  val : Nat
  isLt : val < 2 ^ 32
deriving DecidableEq

/-- An IPv6 address. -/
structure V6 where
  val : Nat
  isLt : val < 2 ^ 128
deriving DecidableEq

/-- The numeric address handed to the dialer (`DST-5`). -/
inductive Addr where
  | v4 (a : V4)
  | v6 (a : V6)
deriving DecidableEq

/-- A prefix: base address and number of host bits (32 or 128 minus the prefix length). -/
structure Cidr where
  base : Nat
  hostBits : Nat
deriving DecidableEq, Repr

/-- Prefix membership. -/
def Cidr.has (c : Cidr) (a : Nat) : Bool :=
  a / 2 ^ c.hostBits == c.base / 2 ^ c.hostBits

/-- `a.b.c.d` as a number. -/
def ip (a b c d : Nat) : Nat := a * 2 ^ 24 + b * 2 ^ 16 + c * 2 ^ 8 + d

/-- The first two 16-bit groups of an IPv6 address, remaining bits zero. -/
def hex2 (a b : Nat) : Nat := a * 2 ^ 112 + b * 2 ^ 96

/-- For an aligned prefix, membership is the expected half-open range. -/
theorem Cidr.has_iff_range (c : Cidr) (a : Nat) (aligned : c.base % 2 ^ c.hostBits = 0) :
    c.has a = true ↔ c.base ≤ a ∧ a < c.base + 2 ^ c.hostBits := by
  have hp : 0 < 2 ^ c.hostBits := Nat.pow_pos (by decide)
  have hb := Nat.div_add_mod c.base (2 ^ c.hostBits)
  have ha := Nat.div_add_mod a (2 ^ c.hostBits)
  have hm := Nat.mod_lt a hp
  simp only [Cidr.has, beq_iff_eq]
  constructor
  · intro h
    rw [h] at ha
    omega
  · rintro ⟨h1, h2⟩
    have l1 : c.base / 2 ^ c.hostBits ≤ a / 2 ^ c.hostBits := Nat.div_le_div_right h1
    have l2 : a / 2 ^ c.hostBits < c.base / 2 ^ c.hostBits + 1 := by
      rw [Nat.div_lt_iff_lt_mul hp, Nat.add_mul, Nat.one_mul, Nat.mul_comm]
      omega
    omega

/-! ## The IPv4 table -/

/-- Refused IPv4 prefixes: every row of the special-purpose registry, those marked globally reachable
included (`registry_rows_refused`), and multicast, which the registry omits and `DST-6` still refuses. -/
def v4Table : List Cidr :=
  [ ⟨ip 0 0 0 0, 24⟩        -- this network, unspecified
  , ⟨ip 10 0 0 0, 24⟩       -- private
  , ⟨ip 100 64 0 0, 22⟩     -- shared address space (CGNAT)
  , ⟨ip 127 0 0 0, 24⟩      -- loopback
  , ⟨ip 169 254 0 0, 16⟩    -- link-local, cloud metadata
  , ⟨ip 172 16 0 0, 20⟩     -- private
  , ⟨ip 192 0 0 0, 8⟩       -- IETF protocol assignments
  , ⟨ip 192 0 2 0, 8⟩       -- documentation
  , ⟨ip 192 31 196 0, 8⟩    -- AS112 anycast
  , ⟨ip 192 52 193 0, 8⟩    -- AMT anycast
  , ⟨ip 192 88 99 0, 8⟩     -- deprecated 6to4 relay anycast
  , ⟨ip 192 168 0 0, 16⟩    -- private
  , ⟨ip 192 175 48 0, 8⟩    -- AS112 anycast
  , ⟨ip 198 18 0 0, 17⟩     -- benchmarking
  , ⟨ip 198 51 100 0, 8⟩    -- documentation
  , ⟨ip 203 0 113 0, 8⟩     -- documentation
  , ⟨ip 224 0 0 0, 28⟩      -- multicast
  , ⟨ip 240 0 0 0, 28⟩ ]    -- reserved, limited broadcast

/-- The well-known IPv4 metadata endpoints, which every policy refuses. The entries an operator adds for its own
networks are `Policy.listed4` and `Policy.listed6`. The last one here is globally routable by every address
table, so only an explicit entry refuses it (finding A-03). -/
def metadata4 : List Nat :=
  [ip 169 254 169 254, ip 100 100 100 200, ip 192 0 0 192, ip 168 63 129 16]

/-- Public unicast IPv4 (`DST-4`). -/
def global4 (n : Nat) : Bool :=
  !(v4Table.any (·.has n)) && !(metadata4.contains n)

/-- The classes `DST-4` names, stated on octets and independently of `v4Table`. -/
inductive Class4 where
  | unspecified | private_ | cgnat | loopback | linkLocal | ietfProtocol
  | documentation | benchmarking | multicast | reserved | broadcast
deriving DecidableEq, Repr

def octet1 (n : Nat) : Nat := n / 2 ^ 24
def octet2 (n : Nat) : Nat := n / 2 ^ 16 % 256
def octet3 (n : Nat) : Nat := n / 2 ^ 8 % 256

/-- Octet-level meaning of each class. -/
def Class4.Mem (n : Nat) : Class4 → Prop
  | .unspecified => octet1 n = 0
  | .private_ => octet1 n = 10 ∨ (octet1 n = 172 ∧ 16 ≤ octet2 n ∧ octet2 n ≤ 31) ∨
      (octet1 n = 192 ∧ octet2 n = 168)
  | .cgnat => octet1 n = 100 ∧ 64 ≤ octet2 n ∧ octet2 n ≤ 127
  | .loopback => octet1 n = 127
  | .linkLocal => octet1 n = 169 ∧ octet2 n = 254
  | .ietfProtocol => octet1 n = 192 ∧ octet2 n = 0 ∧ octet3 n = 0
  | .documentation => (octet1 n = 192 ∧ octet2 n = 0 ∧ octet3 n = 2) ∨
      (octet1 n = 198 ∧ octet2 n = 51 ∧ octet3 n = 100) ∨
      (octet1 n = 203 ∧ octet2 n = 0 ∧ octet3 n = 113)
  | .benchmarking => octet1 n = 198 ∧ (octet2 n = 18 ∨ octet2 n = 19)
  | .multicast => 224 ≤ octet1 n ∧ octet1 n ≤ 239
  | .reserved => 240 ≤ octet1 n ∧ octet1 n ≤ 255
  | .broadcast => n = 2 ^ 32 - 1

theorem global4_false_of_row {n : Nat} (c : Cidr) (hc : c ∈ v4Table) (h : c.has n = true) :
    global4 n = false := by
  have : v4Table.any (·.has n) = true := List.any_eq_true.mpr ⟨c, hc, h⟩
  simp [global4, this]

/-- Every address in a class `DST-4` names is refused. -/
theorem forbidden_ipv4_class_refused (k : Class4) (n : Nat) (h : k.Mem n) :
    global4 n = false := by
  cases k <;> simp only [Class4.Mem, octet1, octet2, octet3] at h
  case unspecified =>
    exact global4_false_of_row ⟨ip 0 0 0 0, 24⟩ (by decide) (by simp [Cidr.has, ip]; omega)
  case private_ =>
    rcases h with h | h | h
    · exact global4_false_of_row ⟨ip 10 0 0 0, 24⟩ (by decide) (by simp [Cidr.has, ip]; omega)
    · exact global4_false_of_row ⟨ip 172 16 0 0, 20⟩ (by decide) (by simp [Cidr.has, ip]; omega)
    · exact global4_false_of_row ⟨ip 192 168 0 0, 16⟩ (by decide) (by simp [Cidr.has, ip]; omega)
  case cgnat =>
    exact global4_false_of_row ⟨ip 100 64 0 0, 22⟩ (by decide) (by simp [Cidr.has, ip]; omega)
  case loopback =>
    exact global4_false_of_row ⟨ip 127 0 0 0, 24⟩ (by decide) (by simp [Cidr.has, ip]; omega)
  case linkLocal =>
    exact global4_false_of_row ⟨ip 169 254 0 0, 16⟩ (by decide) (by simp [Cidr.has, ip]; omega)
  case ietfProtocol =>
    exact global4_false_of_row ⟨ip 192 0 0 0, 8⟩ (by decide) (by simp [Cidr.has, ip]; omega)
  case documentation =>
    rcases h with h | h | h
    · exact global4_false_of_row ⟨ip 192 0 2 0, 8⟩ (by decide) (by simp [Cidr.has, ip]; omega)
    · exact global4_false_of_row ⟨ip 198 51 100 0, 8⟩ (by decide) (by simp [Cidr.has, ip]; omega)
    · exact global4_false_of_row ⟨ip 203 0 113 0, 8⟩ (by decide) (by simp [Cidr.has, ip]; omega)
  case benchmarking =>
    exact global4_false_of_row ⟨ip 198 18 0 0, 17⟩ (by decide) (by simp [Cidr.has, ip]; omega)
  case multicast =>
    exact global4_false_of_row ⟨ip 224 0 0 0, 28⟩ (by decide) (by simp [Cidr.has, ip]; omega)
  case reserved =>
    exact global4_false_of_row ⟨ip 240 0 0 0, 28⟩ (by decide) (by simp [Cidr.has, ip]; omega)
  case broadcast =>
    exact global4_false_of_row ⟨ip 240 0 0 0, 28⟩ (by decide) (by simp [Cidr.has, ip]; omega)

/-- Every listed metadata endpoint is refused, including the globally routable one. -/
theorem metadata_endpoint_refused (n : Nat) (h : n ∈ metadata4) : global4 n = false := by
  have : metadata4.contains n = true := by simpa using h
  simp only [global4, this, Bool.not_true, Bool.and_false]

/-! ## The IPv6 rule -/

/-- Global unicast space, `2000::/3`. Everything outside it is refused, which covers loopback,
unspecified, unique-local, link-local, site-local, multicast, IPv4-mapped, IPv4-compatible,
both NAT64 prefixes, discard-only and unallocated space without needing a row for each. -/
def gua : Cidr := ⟨hex2 0x2000 0, 125⟩

/-- Refused prefixes inside `2000::/3`. -/
def v6Table : List Cidr :=
  [ ⟨hex2 0x2001 0, 105⟩                              -- 2001::/23, includes Teredo and ORCHID
  , ⟨hex2 0x2001 0x0db8, 96⟩                          -- 2001:db8::/32, documentation
  , ⟨hex2 0x2002 0, 112⟩                              -- 2002::/16, 6to4
  , ⟨hex2 0x2620 0x004f + 0x8000 * 2 ^ 80, 80⟩        -- 2620:4f:8000::/48, AS112 anycast
  , ⟨hex2 0x3fff 0, 108⟩ ]                            -- 3fff::/20, documentation

/-- Public unicast IPv6 (`DST-4`). -/
def global6 (n : Nat) : Bool := gua.has n && !(v6Table.any (·.has n))

inductive Class6 where
  | unspecified | loopback | uniqueLocal | linkLocal | siteLocal | multicast
  | documentation | discardOnly
deriving DecidableEq, Repr

/-- Meaning of each IPv6 class on the leading bits. -/
def Class6.Mem (n : Nat) : Class6 → Prop
  | .unspecified => n = 0
  | .loopback => n = 1
  | .uniqueLocal => n / 2 ^ 120 = 0xfc ∨ n / 2 ^ 120 = 0xfd
  | .linkLocal => 0xfe80 ≤ n / 2 ^ 112 ∧ n / 2 ^ 112 ≤ 0xfebf
  | .siteLocal => 0xfec0 ≤ n / 2 ^ 112 ∧ n / 2 ^ 112 ≤ 0xfeff
  | .multicast => n / 2 ^ 120 = 0xff
  | .documentation => n / 2 ^ 96 = 0x20010db8 ∨ n / 2 ^ 108 = 0x3fff0
  | .discardOnly => n / 2 ^ 64 = 0x0100000000000000

theorem global6_false_of_not_gua {n : Nat} (h : n / 2 ^ 125 ≠ 1) : global6 n = false := by
  have : gua.has n = false := by
    simp only [Cidr.has, gua, hex2, beq_eq_false_iff_ne]
    omega
  simp [global6, this]

theorem global6_false_of_row {n : Nat} (c : Cidr) (hc : c ∈ v6Table) (h : c.has n = true) :
    global6 n = false := by
  have : v6Table.any (·.has n) = true := List.any_eq_true.mpr ⟨c, hc, h⟩
  simp [global6, this]

/-- Every IPv6 address in a class `DST-4` names is refused. -/
theorem forbidden_ipv6_class_refused (k : Class6) (n : Nat) (h : k.Mem n) :
    global6 n = false := by
  cases k <;> simp only [Class6.Mem] at h
  case documentation =>
    rcases h with h | h
    · exact global6_false_of_row ⟨hex2 0x2001 0x0db8, 96⟩ (by decide)
        (by simp [Cidr.has, hex2]; omega)
    · exact global6_false_of_row ⟨hex2 0x3fff 0, 108⟩ (by decide)
        (by simp [Cidr.has, hex2]; omega)
  all_goals exact global6_false_of_not_gua (by omega)

/-! ## IPv6 forms that carry an IPv4 address -/

/-- The transition formats. `nat64Local48` is the RFC 6052 layout of a `/48` prefix, which splits
the IPv4 address around the reserved octet; `nat64Local96` is a `/96` carved from that `/48`. -/
inductive Encap where
  | mapped | compatible | nat64WellKnown | nat64Local48 | nat64Local96 | sixToFour | teredo
deriving DecidableEq, Repr

/-- `e.Carries x v`: the IPv6 number `x` is an `e`-encapsulation of the IPv4 number `v`, with
every bit the format leaves free chosen by the attacker. -/
def Encap.Carries (x v : Nat) : Encap → Prop
  | .mapped => x = 0xffff * 2 ^ 32 + v
  | .compatible => x = v
  | .nat64WellKnown => x = hex2 0x0064 0xff9b + v
  | .nat64Local48 => ∃ s, s < 2 ^ 40 ∧
      x = hex2 0x0064 0xff9b + 2 ^ 80 + v / 2 ^ 16 * 2 ^ 64 + v % 2 ^ 16 * 2 ^ 40 + s
  | .nat64Local96 => ∃ m, m < 2 ^ 48 ∧ x = hex2 0x0064 0xff9b + 2 ^ 80 + m * 2 ^ 32 + v
  | .sixToFour => ∃ s, s < 2 ^ 80 ∧ x = 0x2002 * 2 ^ 112 + v * 2 ^ 80 + s
  | .teredo => ∃ server fp, server < 2 ^ 32 ∧ fp < 2 ^ 32 ∧
      x = 0x2001 * 2 ^ 112 + server * 2 ^ 64 + fp * 2 ^ 32 + (2 ^ 32 - 1 - v)

/-- No IPv4-carrying IPv6 form is public unicast, whatever IPv4 address it carries. -/
theorem encapsulation_never_global (e : Encap) (x v : Nat) (hv : v < 2 ^ 32)
    (h : e.Carries x v) : global6 x = false := by
  cases e <;> simp only [Encap.Carries, hex2] at h
  case sixToFour =>
    obtain ⟨s, hs, rfl⟩ := h
    exact global6_false_of_row ⟨hex2 0x2002 0, 112⟩ (by decide)
      (by simp only [Cidr.has, hex2, beq_iff_eq]; omega)
  case teredo =>
    obtain ⟨sv, fp, h1, h2, rfl⟩ := h
    exact global6_false_of_row ⟨hex2 0x2001 0, 105⟩ (by decide)
      (by simp only [Cidr.has, hex2, beq_iff_eq]; omega)
  case nat64Local48 =>
    obtain ⟨s, hs, rfl⟩ := h
    exact global6_false_of_not_gua (by omega)
  case nat64Local96 =>
    obtain ⟨m, hm, rfl⟩ := h
    exact global6_false_of_not_gua (by omega)
  all_goals exact global6_false_of_not_gua (by omega)

/-! ## The relay's configured policy -/

/-- A NAT64 prefix the relay's network translates besides `64:ff9b::/96` (`DST-4`), with the
position of the IPv4 address inside it, which RFC 6052 makes depend on the prefix length. `embedded`
is taken on trust: the theorems hold for the IPv4 address it returns, and it must be the one the
network translates to. -/
structure Translated where
  prefix_ : Cidr
  embedded : Nat → Nat

/-- What check 5 of `WIR-6` evaluates against. The `/v2/` fields are options that `/v1/` does not have;
`Policy.withoutOptions` is what is left for it. -/
structure Policy where
  /-- `DST-4`: the inventory of self addresses and of `translated` prefixes is complete and current. -/
  inventoryCurrent : Bool
  self4 : List Nat
  self6 : List Nat
  /-- `DST-4`: the metadata endpoints the operator lists besides `metadata4`. -/
  listed4 : List Nat
  listed6 : List Nat
  /-- `/v2/` profile: the required environment inventory is complete and current. -/
  envCurrent : Bool
  env4 : List Cidr
  env6 : List Cidr
  /-- `/v2/` profile: declared tunnel coverage (`DST-2`). -/
  coversPort : Nat → Bool
  covers4 : Bool
  covers6 : Bool
  /-- Whether `64:ff9b::/96` is decoded and re-checked instead of refused outright. `DST-4` allows
  both; the theorems below hold for both settings. -/
  decodeNat64 : Bool
  translated : List Translated

/-- The policy with no environment exclusion and full tunnel coverage. -/
def Policy.withoutOptions (p : Policy) : Policy :=
  { p with
    envCurrent := true, env4 := [], env6 := []
    coversPort := fun _ => true, covers4 := true, covers6 := true }

/-- IPv4 admission: public unicast, not this relay, not an excluded environment target, not a listed metadata
endpoint. -/
def admit4 (p : Policy) (n : Nat) : Bool :=
  p.inventoryCurrent && p.envCurrent && global4 n && !(p.self4.contains n) &&
    !(p.env4.any (·.has n)) && !(p.listed4.contains n)

/-- The well-known NAT64 prefix. -/
def nat64 : Cidr := ⟨hex2 0x0064 0xff9b, 32⟩

/-- IPv6 admission. -/
def admit6 (p : Policy) (n : Nat) : Bool :=
  p.inventoryCurrent && p.envCurrent && !(p.self6.contains n) && !(p.env6.any (·.has n)) &&
    !(p.listed6.contains n) &&
    p.translated.all (fun t => !t.prefix_.has n || admit4 p (t.embedded n)) &&
    (global6 n || (p.decodeNat64 && nat64.has n && admit4 p (n % 2 ^ 32)))

/-- `DST-4` for a numeric address, whatever the declared coverage says of its family. -/
def eligible (p : Policy) : Addr → Bool
  | .v4 a => admit4 p a.val
  | .v6 a => admit6 p a.val

/-- `DST-2`: the declared coverage has the address family. -/
def covers (p : Policy) : Addr → Bool
  | .v4 _ => p.covers4
  | .v6 _ => p.covers6

/-- `DST-2` and `DST-4` admission of a numeric address. -/
def admitAddr (p : Policy) : Addr → Bool
  | .v4 a => p.covers4 && admit4 p a.val
  | .v6 a => p.covers6 && admit6 p a.val

theorem admitAddr_eq (p : Policy) (a : Addr) : admitAddr p a = (covers p a && eligible p a) := by
  cases a <;> rfl

/-- Check 5 for one address and port. -/
def admitTarget (p : Policy) (port : Nat) (a : Addr) : Bool :=
  p.coversPort port && admitAddr p a

/-- **SSRF soundness.** If the policy refuses an IPv4 address, for whatever reason (class,
metadata endpoint, own address, excluded environment, stale inventory), then it refuses every
IPv6 address that encapsulates it, whether or not the coverage has IPv6. -/
theorem ssrf_encapsulated_ipv4_ineligible (p : Policy) (e : Encap) (v : V4) (x : V6)
    (carries : e.Carries x.val v.val) (refused : admit4 p v.val = false) :
    eligible p (.v6 x) = false := by
  have hg := encapsulation_never_global e x.val v.val v.isLt carries
  have hv := v.isLt
  suffices h : (nat64.has x.val && admit4 p (x.val % 2 ^ 32)) = false by
    simp only [eligible, admit6, hg, Bool.false_or, Bool.and_assoc, h, Bool.and_false]
  cases hn : nat64.has x.val with
  | false => rfl
  | true =>
    simp only [nat64, Cidr.has, hex2, beq_iff_eq] at hn
    have : x.val % 2 ^ 32 = v.val := by
      cases e <;> simp only [Encap.Carries, hex2] at carries
      case nat64Local48 => obtain ⟨s, hs, h⟩ := carries; omega
      case nat64Local96 => obtain ⟨s, hs, h⟩ := carries; omega
      case sixToFour => obtain ⟨s, hs, h⟩ := carries; omega
      case teredo => obtain ⟨s, f, hs, hf, h⟩ := carries; omega
      all_goals omega
    rw [this, refused]
    rfl

theorem ssrf_encapsulated_ipv4_refused (p : Policy) (e : Encap) (v : V4) (x : V6)
    (carries : e.Carries x.val v.val) (refused : admit4 p v.val = false) :
    admitAddr p (.v6 x) = false := by
  simp [admitAddr_eq, ssrf_encapsulated_ipv4_ineligible p e v x carries refused]

/-- The class form: any IPv6 wrapping of a loopback, private, link-local, CGNAT, multicast, ...
IPv4 address is refused under every policy. -/
theorem ssrf_encapsulated_class_refused (p : Policy) (e : Encap) (k : Class4) (v : V4) (x : V6)
    (carries : e.Carries x.val v.val) (cls : k.Mem v.val) : admitAddr p (.v6 x) = false :=
  ssrf_encapsulated_ipv4_refused p e v x carries (by
    simp [admit4, forbidden_ipv4_class_refused k v.val cls])

/-- The relay's own IPv4 addresses cannot be reached through an IPv6 wrapping either. -/
theorem ssrf_encapsulated_self_refused (p : Policy) (e : Encap) (v : V4) (x : V6)
    (carries : e.Carries x.val v.val) (own : v.val ∈ p.self4) : admitAddr p (.v6 x) = false :=
  ssrf_encapsulated_ipv4_refused p e v x carries (by simp [admit4, own])

/-- With NAT64 decoding off, no IPv4-carrying form is admitted at all. -/
theorem strict_policy_refuses_all_encapsulation (p : Policy) (strict : p.decodeNat64 = false)
    (e : Encap) (v : V4) (x : V6) (carries : e.Carries x.val v.val) :
    admitAddr p (.v6 x) = false := by
  simp [admitAddr, admit6, encapsulation_never_global e x.val v.val v.isLt carries, strict]

/-- `DST-4`: "unless this rule admits the embedded IPv4 address too". An admitted address under
`64:ff9b::/96` embeds an admitted IPv4 address. -/
theorem nat64_judged_by_embedded_ipv4 (p : Policy) (x : V6) (under : nat64.has x.val = true)
    (h : admitAddr p (.v6 x) = true) : admit4 p (x.val % 2 ^ 32) = true := by
  have hg : global6 x.val = false := by
    simp only [nat64, Cidr.has, hex2, beq_iff_eq] at under
    exact global6_false_of_not_gua (by omega)
  simp only [admitAddr, admit6, hg, Bool.false_or, Bool.and_eq_true] at h
  exact h.2.2.2

/-- `DST-4`: "or under any other NAT64 prefix its network translates", at any prefix length. -/
theorem translated_prefix_judged_by_embedded_ipv4 (p : Policy) (t : Translated)
    (listed : t ∈ p.translated) (x : V6) (under : t.prefix_.has x.val = true)
    (h : admitAddr p (.v6 x) = true) : admit4 p (t.embedded x.val) = true := by
  simp only [admitAddr, admit6, Bool.and_eq_true, List.all_eq_true] at h
  simpa [under] using h.2.1.2 t listed

/-- The prefixes `DST-4` refuses outright: mapped, compatible, 6to4, Teredo. -/
def refusedOutright : List Cidr :=
  [⟨0xffff * 2 ^ 32, 32⟩, ⟨0, 32⟩, ⟨hex2 0x2002 0, 112⟩, ⟨hex2 0x2001 0, 96⟩]

/-- Every address under those prefixes is refused, whatever its other bits say, so a second IPv4
field (Teredo's server, a 6to4 interface id) is no way in either. -/
theorem embedding_prefix_refused_outright (p : Policy) (c : Cidr) (hc : c ∈ refusedOutright)
    (x : V6) (under : c.has x.val = true) : admitAddr p (.v6 x) = false := by
  suffices h : global6 x.val = false ∧ nat64.has x.val = false by
    simp [admitAddr, admit6, h.1, h.2]
  simp only [refusedOutright, List.mem_cons, List.not_mem_nil, or_false] at hc
  simp only [nat64, Cidr.has, hex2, beq_eq_false_iff_ne]
  rcases hc with rfl | rfl | rfl | rfl <;> simp only [Cidr.has, hex2, beq_iff_eq] at under
  · exact ⟨global6_false_of_not_gua (by omega), by omega⟩
  · exact ⟨global6_false_of_not_gua (by omega), by omega⟩
  · exact ⟨global6_false_of_row ⟨hex2 0x2002 0, 112⟩ (by decide)
      (by simp only [Cidr.has, hex2, beq_iff_eq]; omega), by omega⟩
  · exact ⟨global6_false_of_row ⟨hex2 0x2001 0, 105⟩ (by decide)
      (by simp only [Cidr.has, hex2, beq_iff_eq]; omega), by omega⟩

/-- What admission guarantees about the address actually dialed. -/
theorem admitted_address_sound (p : Policy) (a : Addr) (h : admitAddr p a = true) :
    p.inventoryCurrent = true ∧ p.envCurrent = true ∧
      match a with
      | .v4 x => global4 x.val = true ∧ x.val ∉ p.self4 ∧ ∀ c ∈ p.env4, c.has x.val = false
      | .v6 x => x.val ∉ p.self6 ∧ (∀ c ∈ p.env6, c.has x.val = false) ∧
          (∀ t ∈ p.translated, t.prefix_.has x.val = true → admit4 p (t.embedded x.val) = true) ∧
          (global6 x.val = true ∨ (nat64.has x.val = true ∧ admit4 p (x.val % 2 ^ 32) = true)) := by
  cases a with
  | v4 x =>
    simp [admitAddr, admit4] at h
    simp_all
  | v6 x =>
    have ht := fun t ht under => translated_prefix_judged_by_embedded_ipv4 p t ht x under h
    simp [admitAddr, admit6] at h
    refine ⟨h.2.1.1.1.1.1.1, h.2.1.1.1.1.1.2, h.2.1.1.1.1.2, ?_, ht, ?_⟩
    · intro c hc
      exact h.2.1.1.1.2 c hc
    · rcases h.2.2 with g | g
      · exact .inl g
      · exact .inr ⟨g.1.2, g.2⟩

/-- `DST-4`: every endpoint the operator lists is refused by exact address, in either family. -/
theorem listed_endpoint_refused (p : Policy) :
    (∀ x : V4, x.val ∈ p.listed4 → admitAddr p (.v4 x) = false) ∧
      ∀ x : V6, x.val ∈ p.listed6 → admitAddr p (.v6 x) = false := by
  constructor <;> intro x h <;> simp [admitAddr, admit4, admit6, h]

/-- `DST-4`: missing, stale or incomplete self inventory fails closed. -/
theorem stale_inventory_fails_closed (p : Policy) (a : Addr) (h : p.inventoryCurrent = false) :
    admitAddr p a = false := by
  cases a <;> simp [admitAddr, admit4, admit6, h]

/-- The `/v2/` options only refuse: what a policy admits, it admits without them too. -/
theorem options_only_refuse (p : Policy) (port : Nat) (a : Addr) (h : admitTarget p port a = true) :
    admitTarget p.withoutOptions port a = true := by
  have v4 : ∀ n, admit4 p n = true → admit4 p.withoutOptions n = true := by
    intro n h
    simp only [admit4, Bool.and_eq_true] at h
    show (p.inventoryCurrent && true && global4 n && !(p.self4.contains n) && true &&
      !(p.listed4.contains n)) = true
    rw [h.1.1.1.1.1, h.1.1.1.2, h.1.1.2, h.2]
    rfl
  cases a with
  | v4 x =>
    simp only [admitTarget, admitAddr, Bool.and_eq_true] at h
    exact v4 _ h.2.2
  | v6 x =>
    simp only [admitTarget, admitAddr, admit6, Bool.and_eq_true, Bool.or_eq_true,
      List.all_eq_true] at h
    obtain ⟨_, _, ⟨⟨⟨⟨⟨⟨h1, _⟩, h2⟩, _⟩, h5⟩, h3⟩, h4⟩⟩ := h
    have h3' : p.translated.all
        (fun t => !t.prefix_.has x.val || admit4 p.withoutOptions (t.embedded x.val)) = true :=
      List.all_eq_true.mpr fun t ht => by
        rcases h3 t ht with g | g
        · simp [g]
        · simp [v4 _ g]
    have h4' : (global6 x.val ||
        (p.decodeNat64 && nat64.has x.val && admit4 p.withoutOptions (x.val % 2 ^ 32))) = true := by
      rcases h4 with g | ⟨g, g'⟩
      · simp [g]
      · simp [g, v4 _ g']
    show (p.inventoryCurrent && true && !(p.self6.contains x.val) && true &&
      !(p.listed6.contains x.val) &&
      p.translated.all (fun t => !t.prefix_.has x.val || admit4 p.withoutOptions (t.embedded x.val)) &&
      (global6 x.val ||
        (p.decodeNat64 && nat64.has x.val && admit4 p.withoutOptions (x.val % 2 ^ 32)))) = true
    rw [h1, h2, h5, h3', h4']
    rfl

/-- An environment exclusion covers the whole host: no port reaches it. Only `/v2/` has such
exclusions (`Session.policyFor`). -/
theorem environment_exclusion_covers_every_port (p : Policy) (c : Cidr) (hc : c ∈ p.env4)
    (v : V4) (h : c.has v.val = true) (port : Nat) : admitTarget p port (.v4 v) = false := by
  have : p.env4.any (·.has v.val) = true := List.any_eq_true.mpr ⟨c, hc, h⟩
  simp [admitTarget, admitAddr, admit4, this]

/-- `DST-2`: a port outside the declared coverage is refused at check 5. Only `/v2/` can declare
one (`Session.policyFor`). -/
theorem uncovered_port_refused (p : Policy) (port : Nat) (a : Addr)
    (h : p.coversPort port = false) : admitTarget p port a = false := by
  simp [admitTarget, h]

/-! ## DNS answers (`DST-5`, `WIR-11`) -/

/-- All answers must pass `DST-4`; the first in a covered family is dialed. The list is in the order `DST-5` gives, IPv4 answers
before IPv6 ones: ordering what the resolver returned is the relay's step before this one. A name that yields no answer is the empty list,
which `DST-5` refuses as `address` (finding A-12). -/
def admitAnswers (p : Policy) (port : Nat) (as : List Addr) : Option Addr :=
  if p.coversPort port && as.all (eligible p) then as.find? (covers p) else none

/-- One forbidden answer refuses the connection, wherever it is in the answer list and whether or not its
family is covered. -/
theorem dns_any_forbidden_answer_refused (p : Policy) (port : Nat) (as : List Addr) (a : Addr)
    (mem : a ∈ as) (bad : eligible p a = false) : admitAnswers p port as = none := by
  have : as.all (eligible p) = false := List.all_eq_false.mpr ⟨a, mem, by simp [bad]⟩
  simp [admitAnswers, this]

/-- `DST-5`: when no answer is forbidden, the first covered one is dialed, whatever uncovered ones come
before it. -/
theorem first_covered_answer_dialed (p : Policy) (port : Nat) (before rest : List Addr) (a : Addr)
    (open_ : p.coversPort port = true) (fine : ∀ b ∈ before ++ a :: rest, eligible p b = true)
    (skipped : ∀ b ∈ before, covers p b = false) (covered : covers p a = true) :
    admitAnswers p port (before ++ a :: rest) = some a := by
  have all : (before ++ a :: rest).all (eligible p) = true := List.all_eq_true.mpr fine
  have none_ : before.find? (covers p) = none :=
    List.find?_eq_none.mpr fun b hb => by simp [skipped b hb]
  simp only [admitAnswers, open_, all, Bool.and_self, ite_true, List.find?_append, none_,
    Option.none_or, List.find?_cons, covered]

/-- `DST-5`: a name whose answers are all in an uncovered family is refused. So is one without answers. -/
theorem uncovered_answers_refused (p : Policy) (port : Nat) (as : List Addr)
    (h : ∀ a ∈ as, covers p a = false) : admitAnswers p port as = none := by
  have : as.find? (covers p) = none := List.find?_eq_none.mpr fun a ha => by simp [h a ha]
  simp [admitAnswers, this]

/-- **`DST-4`, IPv4 behind IPv6 (finding A-01).** Take any IPv4 address in a class `DST-4` names
(loopback, link-local with the metadata service, RFC 1918, unspecified, ...), any metadata endpoint, the
operator's included, or any address of the relay's own. No mapped, compatible, NAT64, 6to4 or Teredo form of
it is admitted on any port under any policy, and one such DNS answer refuses the connection. -/
theorem no_forbidden_ipv4_behind_ipv6 (p : Policy) (e : Encap) (v : V4) (x : V6)
    (carries : e.Carries x.val v.val)
    (forbidden : (∃ k : Class4, k.Mem v.val) ∨ v.val ∈ metadata4 ∨ v.val ∈ p.listed4 ∨ v.val ∈ p.self4) :
    (∀ port, admitTarget p port (.v6 x) = false) ∧
      ∀ port as, .v6 x ∈ as → admitAnswers p port as = none := by
  have refused : admit4 p v.val = false := by
    rcases forbidden with ⟨k, h⟩ | h | h | h
    · simp [admit4, forbidden_ipv4_class_refused k v.val h]
    · simp [admit4, metadata_endpoint_refused v.val h]
    · simp [admit4, h]
    · simp [admit4, h]
  exact ⟨fun port => by simp [admitTarget, ssrf_encapsulated_ipv4_refused p e v x carries refused],
    fun port as mem => dns_any_forbidden_answer_refused p port as _ mem
      (ssrf_encapsulated_ipv4_ineligible p e v x carries refused)⟩

/-- The address given to the dialer is one of the checked answers and passed the check, so there
is no second resolution to rebind. -/
theorem dialed_address_was_checked (p : Policy) (port : Nat) (as : List Addr) (a : Addr)
    (h : admitAnswers p port as = some a) : a ∈ as ∧ admitTarget p port a = true := by
  simp only [admitAnswers] at h
  split at h
  · next hall =>
    simp only [Bool.and_eq_true] at hall
    have mem := List.mem_of_find?_eq_some h
    have fine := List.all_eq_true.mp hall.2 a mem
    exact ⟨mem, by simp [admitTarget, admitAddr_eq, hall.1, List.find?_some h, fine]⟩
  · cases h

/-! ## What the registries alone would admit

`DST-6` builds on the IANA special-purpose registries and says "The registries only add refusals".
The definitions below are the classifier that sentence rules out, one that uses nothing else:
longest matching row, "Globally Reachable" column, and admit when no row matches. Rows were
transcribed offline and cross-checked against the registry-derived tables in CPython 3.14's
`ipaddress`; `N/A` is treated as not reachable, and the narrowest rows inside `2001::/23` are left
out because no theorem below touches that prefix.
-/

structure RegistryRow where
  prefix_ : Cidr
  reachable : Bool

def registry4 : List RegistryRow :=
  [ ⟨⟨ip 0 0 0 0, 24⟩, false⟩, ⟨⟨ip 10 0 0 0, 24⟩, false⟩, ⟨⟨ip 100 64 0 0, 22⟩, false⟩
  , ⟨⟨ip 127 0 0 0, 24⟩, false⟩, ⟨⟨ip 169 254 0 0, 16⟩, false⟩, ⟨⟨ip 172 16 0 0, 20⟩, false⟩
  , ⟨⟨ip 192 0 0 0, 8⟩, false⟩, ⟨⟨ip 192 0 0 9, 0⟩, true⟩, ⟨⟨ip 192 0 0 10, 0⟩, true⟩
  , ⟨⟨ip 192 0 2 0, 8⟩, false⟩, ⟨⟨ip 192 31 196 0, 8⟩, true⟩, ⟨⟨ip 192 52 193 0, 8⟩, true⟩
  , ⟨⟨ip 192 88 99 0, 8⟩, false⟩, ⟨⟨ip 192 168 0 0, 16⟩, false⟩
  , ⟨⟨ip 192 175 48 0, 8⟩, true⟩, ⟨⟨ip 198 18 0 0, 17⟩, false⟩
  , ⟨⟨ip 198 51 100 0, 8⟩, false⟩, ⟨⟨ip 203 0 113 0, 8⟩, false⟩, ⟨⟨ip 240 0 0 0, 28⟩, false⟩ ]

def registry6 : List RegistryRow :=
  [ ⟨⟨1, 0⟩, false⟩, ⟨⟨0, 0⟩, false⟩, ⟨⟨0xffff * 2 ^ 32, 32⟩, false⟩
  , ⟨⟨hex2 0x64 0xff9b, 32⟩, true⟩                    -- 64:ff9b::/96 is Globally Reachable: True
  , ⟨⟨hex2 0x64 0xff9b + 2 ^ 80, 80⟩, false⟩, ⟨⟨hex2 0x100 0, 64⟩, false⟩
  , ⟨⟨hex2 0x2001 0, 105⟩, false⟩, ⟨⟨hex2 0x2001 3, 96⟩, true⟩
  , ⟨⟨hex2 0x2001 0x20, 100⟩, true⟩, ⟨⟨hex2 0x2001 0x30, 100⟩, true⟩
  , ⟨⟨hex2 0x2001 0xdb8, 96⟩, false⟩, ⟨⟨hex2 0x2002 0, 112⟩, false⟩
  , ⟨⟨hex2 0x2620 0x4f + 0x8000 * 2 ^ 80, 80⟩, true⟩, ⟨⟨hex2 0x3fff 0, 108⟩, false⟩
  , ⟨⟨hex2 0x5f00 0, 112⟩, false⟩, ⟨⟨hex2 0xfc00 0, 121⟩, false⟩
  , ⟨⟨hex2 0xfe80 0, 118⟩, false⟩ ]

def longestMatch (rows : List RegistryRow) (n : Nat) : Option RegistryRow :=
  rows.foldl (fun best r =>
    if r.prefix_.has n then
      match best with
      | none => some r
      | some b => if r.prefix_.hostBits < b.prefix_.hostBits then some r else best
    else best) none

def registryAdmits (rows : List RegistryRow) (n : Nat) : Bool :=
  match longestMatch rows n with
  | none => true
  | some r => r.reachable

/-- Finding A-01, why the rule is needed: the registry alone admits every NAT64 wrapping of every
IPv4 address:
loopback, RFC 1918 and the metadata service included. -/
theorem registry_only_admits_every_nat64_wrapping (v : Nat) (hv : v < 2 ^ 32) :
    registryAdmits registry6 (hex2 0x64 0xff9b + v) = true := by
  have hit (c : Cidr) (b : Bool) (h : c.has (hex2 0x64 0xff9b + v) = b) :
      c.has (hex2 0x64 0xff9b + v) = b := h
  have e1 := hit ⟨1, 0⟩ false (by simp [Cidr.has, hex2]; omega)
  have e2 := hit ⟨0, 0⟩ false (by simp [Cidr.has, hex2])
  have e3 := hit ⟨0xffff * 2 ^ 32, 32⟩ false (by simp [Cidr.has, hex2]; omega)
  have e4 := hit ⟨hex2 0x64 0xff9b, 32⟩ true (by simp [Cidr.has, hex2]; omega)
  have e5 := hit ⟨hex2 0x64 0xff9b + 2 ^ 80, 80⟩ false (by simp [Cidr.has, hex2]; omega)
  have e6 := hit ⟨hex2 0x100 0, 64⟩ false (by simp [Cidr.has, hex2]; omega)
  have e7 := hit ⟨hex2 0x2001 0, 105⟩ false (by simp [Cidr.has, hex2]; omega)
  have e8 := hit ⟨hex2 0x2001 3, 96⟩ false (by simp [Cidr.has, hex2]; omega)
  have e9 := hit ⟨hex2 0x2001 0x20, 100⟩ false (by simp [Cidr.has, hex2]; omega)
  have e10 := hit ⟨hex2 0x2001 0x30, 100⟩ false (by simp [Cidr.has, hex2]; omega)
  have e11 := hit ⟨hex2 0x2001 0xdb8, 96⟩ false (by simp [Cidr.has, hex2]; omega)
  have e12 := hit ⟨hex2 0x2002 0, 112⟩ false (by simp [Cidr.has, hex2]; omega)
  have e13 := hit ⟨hex2 0x2620 0x4f + 0x8000 * 2 ^ 80, 80⟩ false (by simp [Cidr.has, hex2]; omega)
  have e14 := hit ⟨hex2 0x3fff 0, 108⟩ false (by simp [Cidr.has, hex2]; omega)
  have e15 := hit ⟨hex2 0x5f00 0, 112⟩ false (by simp [Cidr.has, hex2]; omega)
  have e16 := hit ⟨hex2 0xfc00 0, 121⟩ false (by simp [Cidr.has, hex2]; omega)
  have e17 := hit ⟨hex2 0xfe80 0, 118⟩ false (by simp [Cidr.has, hex2]; omega)
  simp only [registryAdmits, longestMatch, registry6, List.foldl, e1, e2, e3, e4, e5, e6, e7, e8,
    e9, e10, e11, e12, e13, e14, e15, e16, e17, ite_true, ite_false, Bool.false_eq_true]

/-- Finding A-02, why the rule is needed: the registries carry no multicast, IPv4-compatible or
site-local row. -/
theorem registry_only_admits_forbidden_classes :
    registryAdmits registry4 (ip 224 0 0 1) = true ∧
    registryAdmits registry6 (hex2 0xff02 0 + 1) = true ∧
    registryAdmits registry6 (ip 127 0 0 1) = true ∧
    registryAdmits registry6 (hex2 0xfec0 0 + 1) = true := by
  decide

/-- Finding A-03, why the rule is needed: a cloud metadata endpoint at a public address passes every
address table. -/
theorem registry_only_admits_public_metadata_endpoint :
    registryAdmits registry4 (ip 168 63 129 16) = true ∧
    v4Table.any (·.has (ip 168 63 129 16)) = false := by
  decide

theorem longestMatch_mem (rows : List RegistryRow) (n : Nat) (r : RegistryRow)
    (h : longestMatch rows n = some r) : r ∈ rows ∧ r.prefix_.has n = true := by
  suffices gen : ∀ (l : List RegistryRow) (best : Option RegistryRow),
      (∀ r, best = some r → r ∈ rows ∧ r.prefix_.has n = true) → (∀ r ∈ l, r ∈ rows) →
      ∀ r, l.foldl (fun best r =>
        if r.prefix_.has n then
          match best with
          | none => some r
          | some b => if r.prefix_.hostBits < b.prefix_.hostBits then some r else best
        else best) best = some r → r ∈ rows ∧ r.prefix_.has n = true from
    gen rows none (by simp) (fun _ h => h) r h
  intro l
  induction l with
  | nil => intro best hb _ r h; exact hb r h
  | cons a l ih =>
    intro best hb hl
    refine ih _ ?_ (fun r hr => hl r (List.mem_cons_of_mem _ hr))
    intro r hr
    have ha := hl a List.mem_cons_self
    by_cases hn : a.prefix_.has n = true
    · simp only [hn, ite_true] at hr
      cases best with
      | none => cases hr; exact ⟨ha, hn⟩
      | some b =>
        simp only at hr
        split at hr
        · cases hr; exact ⟨ha, hn⟩
        · exact hb r hr
    · simp only [hn, ite_false, Bool.false_eq_true] at hr
      exact hb r hr

/-- `DST-6`: every address the registries do not mark globally reachable is refused here too. -/
theorem registry_refusals_kept (n : Nat) :
    (registryAdmits registry4 n = false → global4 n = false) ∧
    (registryAdmits registry6 n = false → global6 n = false) := by
  have row (rows : List RegistryRow) (h : registryAdmits rows n = false) :
      ∃ r ∈ rows, r.reachable = false ∧ r.prefix_.has n = true := by
    unfold registryAdmits at h
    split at h
    · cases h
    · next r hr => exact ⟨r, (longestMatch_mem rows n r hr).1, h, (longestMatch_mem rows n r hr).2⟩
  constructor <;> intro h <;> obtain ⟨r, hr, hf, hn⟩ := row _ h
  · have : ∀ r ∈ registry4, r.reachable = false → r.prefix_ ∈ v4Table := by decide
    exact global4_false_of_row _ (this r hr hf) hn
  · have : ∀ r ∈ registry6, r.reachable = false →
        r.prefix_ ∈ v6Table ∨ (r.prefix_.hostBits ≤ 125 ∧ r.prefix_.base / 2 ^ 125 ≠ 1) := by decide
    rcases this r hr hf with h | ⟨h1, h2⟩
    · exact global6_false_of_row _ h hn
    · apply global6_false_of_not_gua
      simp only [Cidr.has, beq_iff_eq] at hn
      have split : 2 ^ 125 = 2 ^ r.prefix_.hostBits * 2 ^ (125 - r.prefix_.hostBits) := by
        rw [← Nat.pow_add]
        congr 1
        omega
      rw [split, ← Nat.div_div_eq_div_mul] at h2 ⊢
      rwa [hn]

/-- A prefix has whatever a narrower one inside it has. -/
theorem Cidr.has_of_inside (c r : Cidr) (n : Nat) (narrower : r.hostBits ≤ c.hostBits)
    (inside : c.has r.base = true) (h : r.has n = true) : c.has n = true := by
  simp only [Cidr.has, beq_iff_eq] at *
  have split : 2 ^ c.hostBits = 2 ^ r.hostBits * 2 ^ (c.hostBits - r.hostBits) := by
    rw [← Nat.pow_add]
    congr 1
    omega
  rw [← inside, split, ← Nat.div_div_eq_div_mul, ← Nat.div_div_eq_div_mul, h]

/-- `DST-6` says "The relay MUST refuse every address under a listed prefix, in either family and also where the
row is marked globally reachable, with one exception: `DST-4` decides on an address under
`64:ff9b::/96`, by the IPv4 address inside it." This is about the address as it stands: `admit6` makes that
exception for a policy that decodes the prefix. -/
theorem registry_rows_refused (n : Nat) :
    (∀ r ∈ registry4, r.prefix_.has n = true → global4 n = false) ∧
    (∀ r ∈ registry6, r.prefix_.has n = true → global6 n = false) := by
  constructor <;> intro r hr hn
  · have : ∀ r ∈ registry4, ∃ c ∈ v4Table, r.prefix_.hostBits ≤ c.hostBits ∧
        c.has r.prefix_.base = true := by decide
    obtain ⟨c, hc, h1, h2⟩ := this r hr
    exact global4_false_of_row c hc (c.has_of_inside _ n h1 h2 hn)
  · have : ∀ r ∈ registry6, (∃ c ∈ v6Table, r.prefix_.hostBits ≤ c.hostBits ∧
        c.has r.prefix_.base = true) ∨ ∃ c : Fin 8, c ≠ 1 ∧ r.prefix_.hostBits ≤ 125 ∧
        (⟨c * 2 ^ 125, 125⟩ : Cidr).has r.prefix_.base = true := by decide
    rcases this r hr with ⟨c, hc, h1, h2⟩ | ⟨c, hc, h1, h2⟩
    · exact global6_false_of_row c hc (c.has_of_inside _ n h1 h2 hn)
    · have := Cidr.has_of_inside _ _ n h1 h2 hn
      apply global6_false_of_not_gua
      simp only [Cidr.has, beq_iff_eq] at this
      omega

/-- The IPv6 entries of `fixtures/refusals/addresses.json`. -/
def refusalFixture6 : List Nat :=
  [ hex2 0x64 0xff9b + ip 127 0 0 1, hex2 0x64 0xff9b + ip 10 0 0 1
  , hex2 0x64 0xff9b + ip 169 254 169 254, ip 127 0 0 1
  , hex2 0x2002 0x7f00 + 2 ^ 80, hex2 0x2001 0 + 0x7f00 * 2 ^ 80 + 2 ^ 64
  , hex2 0xfec0 0 + 1, hex2 0xff0e 0 + 1
  , hex2 0x2620 0x4f + 0x8000 * 2 ^ 80 + 1 ]

/-- `CNF-14`: every address in that file is refused under every policy. -/
theorem refusal_fixture_refused (p : Policy) :
    admit4 p (ip 192 31 196 1) = false ∧
    ∀ x : V6, x.val ∈ refusalFixture6 → admitAddr p (.v6 x) = false := by
  constructor
  · have hg : global4 (ip 192 31 196 1) = false := by decide
    simp [admit4, hg]
  · intro x h
    have : ∀ n ∈ refusalFixture6, global6 n = false ∧
        (nat64.has n = false ∨ global4 (n % 2 ^ 32) = false) := by decide
    obtain ⟨hg, hn | hn⟩ := this _ h <;> simp [admitAddr, admit6, admit4, hg, hn]

/-! ## Non-vacuity -/

/-- A default policy: current inventory, all ports, both families, NAT64 refused. -/
def openPolicy : Policy where
  inventoryCurrent := true
  self4 := []
  self6 := []
  listed4 := []
  listed6 := []
  envCurrent := true
  env4 := []
  env6 := []
  coversPort := fun _ => true
  covers4 := true
  covers6 := true
  decodeNat64 := false
  translated := []

/-- Public controls are admitted, so the refusals above are not a policy that refuses all. -/
theorem public_controls_admitted :
    admitAddr openPolicy (.v4 ⟨ip 8 8 8 8, by decide⟩) = true ∧
    admitAddr openPolicy (.v6 ⟨hex2 0x2606 0x4700 + 1, by decide⟩) = true ∧
    admitAddr { openPolicy with decodeNat64 := true }
      (.v6 ⟨hex2 0x64 0xff9b + ip 8 8 8 8, by decide⟩) = true := by
  decide

/-- A network's own NAT64 prefix in ordinary global unicast space. -/
def ownNat64 : Translated := ⟨⟨hex2 0x2606 0x4700 + 0x64 * 2 ^ 80, 32⟩, (· % 2 ^ 32)⟩

/-- Why `DST-4` puts these prefixes in the inventory that must be complete: nothing in such an address
gives it away. Unlisted, it carries a private IPv4
address past every other check; listed, it is refused, and its public addresses still pass. -/
theorem unlisted_nat64_prefix_admits_private :
    let wrap (v : Nat) (h : hex2 0x2606 0x4700 + 0x64 * 2 ^ 80 + v < 2 ^ 128) : Addr :=
      .v6 ⟨hex2 0x2606 0x4700 + 0x64 * 2 ^ 80 + v, h⟩
    let listed := { openPolicy with translated := [ownNat64] }
    admitAddr openPolicy (wrap (ip 10 0 0 1) (by decide)) = true ∧
    admitAddr listed (wrap (ip 10 0 0 1) (by decide)) = false ∧
    admitAddr listed (wrap (ip 8 8 8 8) (by decide)) = true := by
  decide

end RelayFormal.Destination
