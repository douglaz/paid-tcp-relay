import RelayFormal.Control
import RelayFormal.Session
import RelayFormal.SharedPacing

/-!
# The decisions of the model, for a relay to be compared with

Reads one case on each line of standard input and prints one line for each: what the definitions that the
proofs are about decide. This file reads and prints, and holds no rule. A line it cannot read ends it with an
error.

A case is a list of words with one space between them, the kind first. A list within a word is `-` when it is
empty. Texts are `x` and the hex digits of their bytes; addresses are `4:` or `6:` and a decimal number, and
ranges are an address, `/` and the number of host bits; yes and no are `1` and `0`.
-/

open RelayFormal RelayFormal.Destination RelayFormal.Pacing RelayFormal.Auth

namespace RelayDecide

/-! ## Words -/

abbrev Reader := StateT (List String) Option

/-- The next word, read as `item` says. -/
def next {α : Type} (item : String → Option α) : Reader α := do
  match ← get with
  | word :: rest => set rest; item word
  | [] => failure

def list {α : Type} (between : String) (item : String → Option α) (word : String) : Option (List α) :=
  if word = "-" then some [] else (word.splitOn between).mapM item

def yes : String → Option Bool
  | "1" => some true
  | "0" => some false
  | _ => none

def digit (c : Char) : Option Nat := "0123456789abcdef".toList.findIdx? (· = c)

def text (word : String) : Option String := do
  let rec bytes : List Char → Option (List UInt8)
    | high :: low :: rest => return UInt8.ofNat (16 * (← digit high) + (← digit low)) :: (← bytes rest)
    | [] => some []
    | _ => none
  match word.toList with
  | 'x' :: digits => String.fromUTF8? (ByteArray.mk (← bytes digits).toArray)
  | _ => none

def addr (word : String) : Option Addr := do
  match word.splitOn ":" with
  | ["4", n] => let n ← n.toNat?; if h : n < 2 ^ 32 then some (.v4 ⟨n, h⟩) else none
  | ["6", n] => let n ← n.toNat?; if h : n < 2 ^ 128 then some (.v6 ⟨n, h⟩) else none
  | _ => none

/-- An address and the host bits of the range around it. -/
def range (word : String) : Option (Addr × Nat) := do
  match word.splitOn "/" with
  | [base, bits] => return (← addr base, ← bits.toNat?)
  | _ => none

def ports (word : String) : Option (Nat × Nat) := do
  match word.splitOn "-" with
  | [first, last] => return (← first.toNat?, ← last.toNat?)
  | _ => none

def Addr.v4? : Addr → Option Nat
  | .v4 a => some a.val
  | .v6 _ => none

def Addr.v6? : Addr → Option Nat
  | .v4 _ => none
  | .v6 a => some a.val

def showAddr : Addr → String
  | .v4 a => s!"4:{a.val}"
  | .v6 a => s!"6:{a.val}"

/-! ## Addresses -/

/-- Whether the inventory and the environment are current; own addresses, environment ranges and listed metadata
endpoints; the ranges of covered ports; and whether each family is covered. -/
def policy : Reader Policy := do
  let (inventoryCurrent, envCurrent) := (← next yes, ← next yes)
  let (own, env, listed) := (← next (list "," addr), ← next (list "," range), ← next (list "," addr))
  let covered ← next (list "," ports)
  return {
    inventoryCurrent, envCurrent
    self4 := own.filterMap Addr.v4?, self6 := own.filterMap Addr.v6?
    env4 := env.filterMap fun (a, bits) => (⟨·, bits⟩) <$> Addr.v4? a
    env6 := env.filterMap fun (a, bits) => (⟨·, bits⟩) <$> Addr.v6? a
    listed4 := listed.filterMap Addr.v4?, listed6 := listed.filterMap Addr.v6?
    coversPort := fun port => covered.any fun (first, last) => first ≤ port && port ≤ last
    covers4 := ← next yes, covers6 := ← next yes
    -- `DST-4` lets a relay refuse `64:ff9b::/96` whole.
    decodeNat64 := false, translated := [] }

/-- The ranges the model names, so that whoever compares can look at the edges of each. -/
def ranges : String :=
  let show_ (family : Nat) (c : Cidr) := s!"{family}:{c.base}/{c.hostBits}"
  " ".intercalate <|
    (v4Table ++ registry4.map RegistryRow.prefix_ ++ metadata4.map (Cidr.mk · 0)).map (show_ 4) ++
    (gua :: nat64 :: v6Table ++ refusedOutright ++ registry6.map RegistryRow.prefix_).map (show_ 6)

/-! ## Pacing -/

/-- The figures of the specification, in milliseconds. -/
def millis : Limits where
  spacing := 1000 * specLimits.spacing
  window := 1000 * specLimits.window
  cap := specLimits.cap
  spacing_le := Nat.mul_le_mul_left 1000 specLimits.spacing_le
  ceiling := specLimits.ceiling
  reserve := specLimits.reserve

/-- `TIME:PASS:HOST:PORT:ADDRESS`, `TIME:restart` or `TIME:prune`. -/
def pacingStep (word : String) : Option (Nat × Op (Dial Nat Nat Nat)) := do
  match word.splitOn ":" with
  | [now, "restart"] => return (← now.toNat?, .restart)
  | [now, "prune"] => return (← now.toNat?, .prune)
  | [now, pass, host, port, address] =>
    return (← now.toNat?, .dial ⟨← pass.toNat?, ← host.toNat?, ← port.toNat?, ← address.toNat?⟩)
  | _ => none

/-- One digit for each dial of the schedule: whether it starts. -/
def schedule (steps : List (Nat × Op (Dial Nat Nat Nat))) : String :=
  let run := fun (st, said) (now, op) =>
    let said := match op with
      | .dial d => said ++ (if admits millis st now d then "1" else "0")
      | _ => said
    (sharedStep millis st now op, said)
  (steps.foldl run ((⟨0, 0, [], []⟩ : Shared Nat Nat Nat), "")).2

/-! ## Events and connections -/

abbrev Signed := Auth.Event String String String

/-- An event, and what is known of its cryptography: the id its body hashes to, and whether the signature is one
over the id it carries. The model takes both as given, and so does this program. -/
def event : Reader (Crypto String String String × Signed) := do
  let (pubkey, createdAt, kind) := (← next text, ← next String.toNat?, ← next String.toNat?)
  let tag := fun word => if word = "_" then some [] else list "," text word
  let (tags, content) := (← next (list ";" tag), ← next text)
  let (id, hash, verified) := (← next text, ← next text, ← next yes)
  return (⟨fun _ => hash, fun _ _ _ => verified, fun _ => none⟩, ⟨⟨pubkey, createdAt, kind, tags, content⟩, id, ""⟩)

/-- A connection under `/v2/`: the base URL, the challenge, the path and the three figures. -/
def context : Reader Ctx := do
  return {
    profile := .v2, relayUrl := ← next text, served := [], challenge := ← next text
    host := ← next text, port := ← next String.toNat?, authSkew := ← next String.toNat?
    authTimeout := ← next String.toNat?, dialTimeout := ← next String.toNat? }

/-- What the relay knows at one moment: the time, the key that holds a pass, when that expires and whether it
was revoked, its hosts, the policy, the answers for the host of the path, and whether the pacer lets a dial
start. -/
def world : Reader (Session.World String) := do
  let (now, holder) := (← next String.toNat?, ← next text)
  let pass : Session.Pass :=
    { expiry := ← next String.toNat?, revoked := ← next yes, retired := false, hosts := ← next (list "," text) }
  let (policy, answers, free) := (← policy, ← next (list "," addr), ← next yes)
  return {
    now, policy, passes := fun key => if key = holder then some pass else none
    answers := fun _ => answers, paceFree := fun _ _ _ => free }

def input (ev : Signed) : String → Option (Session.Input String String String)
  | "auth" => some (.auth ev)
  | "text" => some .text
  | "binary" => some (.binary [])
  | "checked" => some .checked
  | "start" => some .startDial
  | "up" => some .dialUp
  | "failed" => some .dialFailed
  | "tick" => some .tick
  | _ => none

def reason : Session.Reason → String
  | .auth => "auth"
  | .pass => "pass"
  | .destination => "destination"
  | .address => "address"
  | .pace => "pace"
  | .dial => "dial"

/-- What the client and the destination see of an action. -/
def seen : Session.Action → Option String
  | .refuse r => some s!"refuse:{reason r}"
  | .ok => some "ok"
  | .dial a => some s!"dial:{showAddr a}"
  | .close code => some s!"close:{code}"
  | _ => none

/-- Runs one connection from its challenge on. Each world comes with the inputs that arrive in it, until the line
ends. -/
partial def connection (C : Crypto String String String) (ctx : Ctx) (ev : Signed)
    (at_ : Session.Conn String String String × List Session.Action) : Reader (List Session.Action) := do
  if (← get).isEmpty then return at_.2
  let w ← world
  let inputs ← next (list "," (input ev))
  connection C ctx ev <| inputs.foldl (init := at_) fun (conn, actions) i =>
    let (conn, more) := Session.step C ctx w conn i
    (conn, actions ++ more)

/-! ## Cases -/

def verdict (sound : Bool) : String := if sound then "yes" else "no"

def decision : Reader String := do
  match ← next some with
  | "ranges" => return ranges
  | "target" => return verdict (admitTarget (← policy) (← next String.toNat?) (← next addr))
  | "answers" =>
    let dialed := admitAnswers (← policy) (← next String.toNat?) (← next (list "," addr))
    return (dialed.map showAddr).getD "none"
  | "pacing" =>
    let steps ← get
    set ([] : List String)
    return schedule (← steps.mapM (pacingStep ·))
  | "auth" =>
    let (ctx, now, C, ev) := (← context, ← next String.toNat?, ← event)
    return verdict (authOk C ctx now ev)
  | "control" =>
    let (url, skew, now, C, ev) := (← next text, ← next String.toNat?, ← next String.toNat?, ← event)
    return verdict (controlOk C url skew now ev)
  | "connection" =>
    let (ctx, C, ev) := (← context, ← event)
    let start := ⟨.awaiting, (← get).head?.bind String.toNat? |>.getD 0⟩
    return " ".intercalate ((← connection C ctx ev (start, [])).filterMap seen)
  | _ => failure

end RelayDecide

def main : IO Unit := do
  let (input, output) := (← IO.getStdin, ← IO.getStdout)
  let mut number := 1
  repeat
    let line ← input.getLine
    if line.isEmpty then break
    match RelayDecide.decision.run ((line.dropEndWhile (· = '\n')).toString.splitOn " ") with
    | some (answer, []) => output.putStrLn answer
    | _ => throw <| IO.userError s!"line {number} is no case: {line.take 80}"
    number := number + 1
