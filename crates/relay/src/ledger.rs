//! The state directory: what each key bought, and what the operator refused.
//!
//! `passes.json`, `blocked.json`, `missing.json` and the copies called `ledger-…` have a fixed form,
//! and their readers refuse a member they do not know. Anything new gets a file of its own, which an
//! earlier version does not open: `removed.json` and its copies, `starts.json`, and `newest.json` and one
//! `daily-…` for each day beside the copies.

use crate::{auth::public_key, policy::canonical, settings::Settings, timing::timing};
use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

/// A quote: one invoice, and the terms it was issued under.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invoice {
    pub operator: String,
    /// The payment hash.
    pub hash: String,
    pub invoice: String,
    pub sats: u64,
    pub length: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pass {
    /// Unix seconds; 0 while no pass has begun.
    pub expires: u64,
    pub revoked: bool,
    pub hosts: BTreeSet<String>,
    pub pending: Option<Invoice>,
    /// The hash of the last invoice that ended, paid or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_invoice: Option<String>,
}

impl Pass {
    pub fn active(&self, now: u64) -> bool {
        !self.revoked && self.expires > now
    }

    /// Whether this key ever had a pass, so that it cannot buy another (`PAS-11`).
    pub fn began(&self) -> bool {
        self.revoked || self.expires != 0
    }

    pub fn invoice_hash(&self) -> Option<&str> {
        self.pending.as_ref().map(|invoice| invoice.hash.as_str()).or(self.bound_invoice.as_deref())
    }
}

/// Passes by relay key.
pub type Book = HashMap<String, Pass>;

/// By relay key, the hosts the operator took off a pass and has not allowed again (`PAS-4`).
pub type Removed = BTreeMap<String, BTreeSet<String>>;

/// What the files of the ledger hold. Each part is shared with whoever writes it or a copy of it.
#[derive(Clone, PartialEq, Eq)]
pub struct Records {
    pub passes: Arc<Book>,
    /// What the operator refuses to every pass.
    pub blocked: Arc<BTreeSet<String>>,
    pub removed: Arc<Removed>,
    /// Payment hashes given up without the node's word on them, kept for investigation.
    pub missing: Arc<BTreeSet<String>>,
}

/// Stands in the list of blocks once the last of them was taken back, because an empty file looks like a lost one
/// to this program and to earlier ones. Every relay refuses this address anyway (`DST-4`).
pub const NO_BLOCK: &str = "0.0.0.0";

/// One change of the ledger. Each replaces one file.
pub enum Edit {
    Pass(String, Pass),
    Block(String),
    /// Takes a block back.
    Unblock(String),
    /// Takes a host off a pass, whatever the pass itself still lists.
    Refuse {
        pass: String,
        host: String,
    },
    /// Takes that back.
    Allow {
        pass: String,
        host: String,
    },
    Missing(String),
    /// Other records in place of some passes, or none.
    Tidy(Arc<Vec<Tidied>>),
}

/// An old record, and what is left of it. It counts only while the pass is still the one it was.
pub struct Tidied {
    pub key: String,
    pub was: Pass,
    pub left: Option<Pass>,
}

impl Records {
    /// A stored removal wins even when the pass still lists the host.
    pub fn exclude_removed(&mut self) {
        let book = Arc::make_mut(&mut self.passes);
        for (key, hosts) in self.removed.iter() {
            if let Some(pass) = book.get_mut(key) {
                pass.hosts.retain(|host| !hosts.contains(host));
            }
        }
    }

    /// Writes every file of the ledger anew that holds something.
    pub fn store(&self, dir: &Path) -> Result<(), ()> {
        replace(dir, "passes.json", &self.passes)?;
        if !self.blocked.is_empty() {
            replace(dir, "blocked.json", &self.blocked)?;
        }
        if !self.removed.is_empty() {
            replace(dir, "removed.json", &self.removed)?;
        }
        if !self.missing.is_empty() {
            replace(dir, "missing.json", &self.missing)?;
        }
        Ok(())
    }

    /// Reads the files of the ledger, and names what is wrong with them.
    pub fn read(dir: &Path) -> Result<Self, String> {
        fn part<T: serde::de::DeserializeOwned + Default>(dir: &Path, name: &str) -> Result<T, String> {
            load(&dir.join(name)).map(Option::unwrap_or_default).map_err(|()| {
                format!("{name} cannot be read, others than its owner can read it, or it is damaged")
            })
        }
        let passes: Book = part(dir, "passes.json").map_err(|error| {
            // Each entry alone, to find the one that is not a pass.
            let entries: BTreeMap<String, serde_json::Value> = part(dir, "passes.json").unwrap_or_default();
            let damaged = entries.into_iter().find(|(_, pass)| Pass::deserialize(pass).is_err());
            damaged.map_or(error, |(key, _)| format!("passes.json: the entry of {key:?} is damaged"))
        })?;
        let mut invoices = BTreeMap::new();
        for (key, pass) in passes.iter().collect::<BTreeMap<_, _>>() {
            let wrong = |what: &str| Err(format!("passes.json: the entry of {key:?} {what}"));
            if public_key(key).is_none() {
                return wrong("is not named by a relay key");
            }
            if pass.hosts.len() > timing().max_destinations || pass.hosts.iter().any(|host| !canonical(host))
            {
                return wrong("has too many destinations, or one that is none");
            }
            let hash = |hash: &str| HEXLOWER.decode(hash.as_bytes()).is_ok_and(|bytes| bytes.len() == 32);
            if pass.pending.as_ref().is_some_and(|q| q.length == 0 || q.sats == 0 || !hash(&q.hash)) {
                return wrong("has a quote without a length, an amount or a payment hash");
            }
            if let Some(other) = pass.invoice_hash().and_then(|hash| invoices.insert(hash, key)) {
                return wrong(&format!("has the invoice of {other:?}"));
            }
        }
        let blocked: BTreeSet<String> = part(dir, "blocked.json")?;
        if let Some(host) = blocked.iter().find(|host| !canonical(host)) {
            return Err(format!("blocked.json: {host:?} is no destination"));
        }
        let removed: Removed = part(dir, "removed.json")?;
        if let Some((key, _)) = removed.iter().find(|(_, hosts)| hosts.iter().any(|host| !canonical(host))) {
            return Err(format!("removed.json: the entry of {key:?} has a destination that is none"));
        }
        let missing: BTreeSet<String> = part(dir, "missing.json")?;
        Ok(Self {
            passes: passes.into(),
            blocked: blocked.into(),
            removed: removed.into(),
            missing: missing.into(),
        })
    }

    /// Writes the file that `edit` changes, and returns what the files hold then.
    pub fn write(mut self, dir: &Path, edit: &Edit) -> Result<Self, ()> {
        match edit {
            Edit::Pass(key, pass) => {
                let taken =
                    |hash| self.passes.iter().any(|(k, p)| k != key && p.invoice_hash() == Some(hash));
                if pass.invoice_hash().is_some_and(taken) {
                    return Err(());
                }
                Arc::make_mut(&mut self.passes).insert(key.clone(), pass.clone());
                replace(dir, "passes.json", &self.passes)?;
            }
            Edit::Block(host) => {
                Arc::make_mut(&mut self.blocked).insert(host.clone());
                replace(dir, "blocked.json", &self.blocked)?;
            }
            Edit::Unblock(host) => {
                let blocked = Arc::make_mut(&mut self.blocked);
                blocked.remove(host);
                if blocked.is_empty() {
                    blocked.insert(NO_BLOCK.into());
                }
                replace(dir, "blocked.json", &self.blocked)?;
            }
            Edit::Refuse { pass, host } | Edit::Allow { pass, host } => {
                // The key stays, even with no hosts, so that the file never looks like a lost one.
                let hosts = Arc::make_mut(&mut self.removed).entry(pass.clone()).or_default();
                match edit {
                    Edit::Refuse { .. } => hosts.insert(host.clone()),
                    _ => hosts.remove(host),
                };
                replace(dir, "removed.json", &self.removed)?;
            }
            Edit::Missing(hash) => {
                Arc::make_mut(&mut self.missing).insert(hash.clone());
                replace(dir, "missing.json", &self.missing)?;
            }
            Edit::Tidy(records) => {
                self.tidy(records);
                replace(dir, "passes.json", &self.passes)?;
            }
        }
        Ok(self)
    }

    pub fn tidy(&mut self, records: &[Tidied]) {
        let passes = Arc::make_mut(&mut self.passes);
        for Tidied { key, was, left } in records {
            if passes.get(key) == Some(was) {
                match left {
                    Some(left) => drop(passes.insert(key.clone(), left.clone())),
                    None => drop(passes.remove(key)),
                }
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub passes: Arc<Book>,
    pub blocked: Arc<BTreeSet<String>>,
}

/// The file beside the numbered copies that holds the state after its last change.
pub const NEWEST: &str = "newest.json";

/// Beside the numbered copies, the copies of single days begin with this. Their number is the day, counted from
/// 1 January 1970, and their form that of `newest.json`.
const DAILY: &str = "daily-";

/// The file in the state directory that says which starts of the program led to this state, and how far. It is
/// written after each change, and `newest.json` after both, so a stop in between never makes the state look
/// older than the copy.
pub const STARTS: &str = "starts.json";

/// How many starts are kept once `newest.json` names the present one. Until then all of them are, because the
/// one it names is among them.
pub const STARTS_KEPT: usize = 256;

/// One start of the program. Two directories that come from one state differ from their next start on, however
/// many changes each has seen.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    pub id: String,
    /// The number of its last change. It goes on from one start to the next.
    pub number: u64,
}

/// The starts behind the state directory, from old to new.
pub fn starts(state_dir: &Path) -> Result<Vec<Start>, ()> {
    Ok(load(&state_dir.join(STARTS))?.unwrap_or_default())
}

/// Adds the start of now. It counts as a change, in case the last one before it was stored without its number.
pub fn start(starts: &mut Vec<Start>) -> Result<(), ()> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| ())?;
    let number = starts.last().map_or(0, |last| last.number) + 1;
    starts.push(Start { id: HEXLOWER.encode(&id), number });
    Ok(())
}

/// All that a relay cannot learn again from anyone. A buyer sees an invoice only once its quote is in here,
/// so that a restored relay knows every invoice that can be paid (`PAS-11`).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Newest {
    /// The starts behind this state. A state directory whose own do not lead at least this far is out of date,
    /// or comes from another restore.
    pub starts: Vec<Start>,
    pub passes: Arc<Book>,
    pub blocked: Arc<BTreeSet<String>>,
    pub removed: Arc<Removed>,
    pub missing: Arc<BTreeSet<String>>,
}

impl Newest {
    pub fn new(starts: Vec<Start>, records: Records) -> Self {
        let Records { passes, blocked, removed, missing } = records;
        Self { starts, passes, blocked, removed, missing }
    }

    pub fn write(&self, dir: &Path) -> Result<(), ()> {
        self.write_as(dir, NEWEST)
    }

    fn write_as(&self, dir: &Path, name: &str) -> Result<(), ()> {
        private_dir(dir)?;
        replace(dir, name, self)?;
        File::open(dir).and_then(|dir| dir.sync_all()).map_err(|_| ())
    }

    /// Keeps the first copy of each day, for the last `keep` days that have one. However often the program starts,
    /// that pushes none of them out.
    pub fn write_daily(&self, dir: &Path, now: u64, keep: usize) -> Result<(), ()> {
        let today = now / 86400;
        let name = format!("{DAILY}{today:020}.json");
        if !dir.join(&name).try_exists().map_err(|_| ())? {
            self.write_as(dir, &name)?;
        }
        let mut days = copies(dir, DAILY)?;
        days.retain(|(day, _)| *day <= today);
        let excess = days.len().saturating_sub(keep);
        days.iter().take(excess).try_for_each(|(_, path)| fs::remove_file(path)).map_err(|_| ())
    }
}

pub fn private_dir(path: &Path) -> Result<(), ()> {
    let meta = fs::metadata(path).map_err(|_| ())?;
    if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
        return Err(());
    }
    Ok(())
}

pub fn load<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, ()> {
    if !path.try_exists().map_err(|_| ())? {
        return Ok(None);
    }
    get(crate::config::owner_only(path).map_err(|_| ())?).map(Some)
}

/// Reads a file in one piece, however many records it has.
fn get<T: serde::de::DeserializeOwned>(mut file: impl Read) -> Result<T, ()> {
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|_| ())?;
    serde_json::from_slice(&bytes).map_err(|_| ())
}

/// Writes one in one piece.
fn put(mut file: impl Write, data: &impl Serialize) -> Result<(), ()> {
    file.write_all(&serde_json::to_vec(data).map_err(|_| ())?).map_err(|_| ())
}

pub fn replace(dir: &Path, name: &str, data: &impl Serialize) -> Result<(), ()> {
    let tmp = dir.join(format!("{name}.new"));
    let file =
        File::options().write(true).create(true).truncate(true).mode(0o600).open(&tmp).map_err(|_| ())?;
    put(&file, data)?;
    file.sync_all().map_err(|_| ())?;
    fs::rename(tmp, dir.join(name)).map_err(|_| ())
}

/// The numbered copies whose names begin with `kind`, oldest first.
fn copies(dir: &Path, kind: &str) -> Result<Vec<(u64, PathBuf)>, ()> {
    let mut copies = Vec::new();
    for entry in fs::read_dir(dir).map_err(|_| ())? {
        let entry = entry.map_err(|_| ())?;
        let name = entry.file_name();
        if let Some(number) = name
            .to_str()
            .and_then(|n| n.strip_prefix(kind)?.strip_suffix(".json"))
            .filter(|n| n.len() == 20)
            .and_then(|n| n.parse::<u64>().ok())
        {
            copies.push((number, entry.path()));
        }
    }
    copies.sort_unstable();
    Ok(copies)
}

/// Whether a relay could start with this state, or what is in its way. This changes nothing.
pub fn check(config: &Settings) -> Result<(), String> {
    Records::read(&config.state_dir)?;
    starts(&config.state_dir).map_err(|()| "starts.json cannot be read or is damaged")?;
    match lost(config) {
        Ok(false) => Ok(()),
        Ok(true) => Err(LOST.into()),
        Err(()) => Err("backup_dir cannot be read".into()),
    }
}

pub const LOST: &str = "the state directory is not the one that newest.json was made from, or is older, or lacks \
                        records that a copy may still hold: see Backup and restore in docs/operating-the-relay.md \
                        for newest.json and the numbered and daily copies";

/// Whether the state does not follow from `newest.json`, or records are missing here that a kept copy holds or
/// may hold. Starting would forget them, and the next copies would replace the good ones. The relay never takes
/// back any of these records, so an empty file counts as missing, and so does a single key that `newest.json`
/// has.
pub fn lost(config: &Settings) -> Result<bool, ()> {
    let (state, dir) = (&config.state_dir, &config.backup_dir);
    let book = load::<Book>(&state.join("passes.json"))?.unwrap_or_default();
    let passes = book.is_empty();
    let blocked = load::<BTreeSet<String>>(&state.join("blocked.json"))?.is_none_or(|b| b.is_empty());
    let removed = load::<Removed>(&state.join("removed.json"))?.is_none_or(|r| r.is_empty());
    let missing = load::<BTreeSet<String>>(&state.join("missing.json"))?.is_none_or(|m| m.is_empty());
    let incomplete = passes || blocked || removed || missing;
    // A numbered copy that nobody can read says nothing against a state that `newest.json` vouches for.
    let mut vouched = false;
    let newest = match load::<Newest>(&dir.join(NEWEST)) {
        Ok(None) => false,
        Ok(Some(copy)) => {
            vouched = true;
            let starts = starts(state)?;
            let follows = |last: &Start| starts.iter().any(|s| s.id == last.id && s.number >= last.number);
            !copy.starts.last().is_none_or(follows)
                || copy.passes.keys().any(|key| !book.contains_key(key))
                || blocked && !copy.blocked.is_empty()
                || removed && !copy.removed.is_empty()
                || missing && !copy.missing.is_empty()
        }
        Err(()) => passes || blocked || removed,
    };
    if newest || !incomplete || !dir.try_exists().map_err(|_| ())? {
        return Ok(newest);
    }
    let ledgers = (passes || blocked)
        && copies(dir, "ledger-")?.iter().any(|(_, path)| match load::<Snapshot>(path) {
            Ok(Some(copy)) => passes && !copy.passes.is_empty() || blocked && !copy.blocked.is_empty(),
            _ => !vouched,
        });
    let removals = removed
        && copies(dir, "removed-")?.iter().any(|(_, path)| match load::<Removed>(path) {
            Ok(Some(copy)) => !copy.is_empty(),
            _ => !vouched,
        });
    let days = copies(dir, DAILY)?.iter().any(|(_, path)| match load::<Newest>(path) {
        Ok(Some(copy)) => {
            passes && !copy.passes.is_empty()
                || blocked && !copy.blocked.is_empty()
                || removed && !copy.removed.is_empty()
                || missing && !copy.missing.is_empty()
        }
        _ => !vouched && (passes || blocked || removed),
    });
    Ok(ledgers || removals || days)
}

/// Adds one copy and lets the oldest go, so that `keep` stay. Removals are copied beside the ledger,
/// under its number.
pub fn copy(dir: &Path, snapshot: &Snapshot, removed: &Removed, keep: usize) -> Result<(), ()> {
    let directory = File::open(dir).map_err(|_| ())?;
    let discard = |path: &Path| fs::remove_file(path).map_err(|_| ());
    let previous = copies(dir, "ledger-")?;
    let sequence = previous.last().map_or(Ok(1), |(n, _)| n.checked_add(1).ok_or(()))?;
    // If publication succeeded before the previous task stopped, recover its retention first.
    let excess = previous.len().saturating_sub(keep);
    for (_, path) in previous.iter().take(excess) {
        discard(path)?;
    }
    if !removed.is_empty() {
        replace(dir, &format!("removed-{sequence:020}.json"), removed)?;
    }
    replace(dir, &format!("ledger-{sequence:020}.json"), snapshot)?;
    directory.sync_all().map_err(|_| ())?;
    if previous.len() >= keep {
        discard(&previous[excess].1)?;
    }
    let oldest = copies(dir, "ledger-")?.first().map_or(sequence, |(n, _)| *n);
    for (_, path) in copies(dir, "removed-")?.iter().filter(|(n, _)| *n < oldest) {
        discard(path)?;
    }
    directory.sync_all().map_err(|_| ())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Lab, Node, Signer, write_private};

    #[test]
    fn missing_records_stop_the_start_while_a_copy_holds_them() {
        let key = Signer::new(1).public();
        let passes = format!(r#"{{"{key}":{{"expires":1,"revoked":true,"hosts":[],"pending":null}}}}"#);
        let passes = passes.as_str();
        let full = format!(r#"{{"passes":{passes},"blocked":["blocked.example"]}}"#);
        let no_blocks = format!(r#"{{"passes":{passes},"blocked":[]}}"#);
        let (empty, blocks) = (r#"{"passes":{},"blocked":[]}"#, r#"["blocked.example"]"#);
        let removed = format!(r#"{{"{key}":["removed.example"]}}"#);
        fn ledger(text: &str) -> (&str, &str) {
            ("ledger", text)
        }
        // Kept copies from old to new, the files in the state directory, and whether the relay starts.
        let (full, no_blocks, removed) = (ledger(&full), ledger(&no_blocks), removed.as_str());
        type Case<'a> = (&'a [(&'a str, &'a str)], [Option<&'a str>; 3], bool);
        let newest = |passes: &str, blocked: &str, removed: &str, missing: &str| {
            format!(
                r#"{{"starts":[],"passes":{passes},"blocked":{blocked},"removed":{removed},"missing":{missing}}}"#
            )
        };
        let other = passes.replace(&key, &Signer::new(2).public());
        let last = [
            newest(passes, "[]", "{}", "[]"),
            newest("{}", blocks, "{}", "[]"),
            newest("{}", "[]", removed, "[]"),
            newest("{}", "[]", "{}", r#"["aa"]"#),
            newest(&other, "[]", "{}", "[]"),
        ];
        let [last, last_blocks, last_removed, last_missing, last_other] =
            last.each_ref().map(|text| ("newest", text.as_str()));
        let cases: [Case; 31] = [
            (&[full], [None, None, None], false),
            (&[full, ledger(empty)], [None, None, None], false),
            (&[full], [Some(passes), None, None], false),
            (&[full], [None, Some(blocks), None], false),
            (&[full], [Some("{}"), Some(blocks), None], false),
            (&[full], [Some(passes), Some("[]"), None], false),
            (&[("ledger", "{")], [None, None, None], false),
            (&[no_blocks, ("ledger", "{")], [Some(passes), None, None], false),
            (&[full, ("removed", removed)], [Some(passes), Some(blocks), None], false),
            (&[full], [Some(passes), Some(blocks), None], true),
            (&[("ledger", "{")], [Some(passes), Some(blocks), None], true),
            (&[no_blocks], [Some(passes), None, None], true),
            (&[ledger(empty)], [Some("{}"), None, None], true),
            (&[full, ("removed", removed)], [Some(passes), Some(blocks), Some(removed)], true),
            (&[], [None, None, None], true),
            (&[last], [None, None, None], false),
            (&[last_blocks], [Some(passes), None, None], false),
            (&[last_removed], [Some(passes), Some(blocks), None], false),
            (&[last_missing], [Some(passes), Some(blocks), Some(removed)], false),
            // One key that only the last copy has, as after the restore of an older one.
            (&[last_other, full], [Some(passes), Some(blocks), Some(removed)], false),
            (&[("newest", "{")], [Some(passes), Some(blocks), None], false),
            (&[("newest", "{")], [Some(passes), Some(blocks), Some(removed)], true),
            (&[last], [Some(passes), None, None], true),
            (&[full, last], [Some(passes), Some(blocks), None], true),
            (&[("ledger", "{"), ("removed", "{"), last], [Some(passes), None, None], true),
            (&[full, last], [Some(passes), None, None], false),
            // The copy of a day counts like the others, with all its parts.
            (&[("daily", last_blocks.1)], [Some(passes), None, None], false),
            (&[("daily", last_missing.1)], [Some(passes), Some(blocks), Some(removed)], false),
            (&[("daily", last.1)], [Some(passes), None, None], true),
            (&[("daily", "{")], [Some(passes), Some(blocks), None], false),
            (&[("daily", "{")], [Some(passes), Some(blocks), Some(removed)], true),
        ];
        for (number, (kept, state, starts)) in cases.into_iter().enumerate() {
            let lab = Lab::new();
            for (n, (kind, text)) in kept.iter().enumerate() {
                let name = if *kind == "newest" { NEWEST.into() } else { format!("{kind}-{n:020}.json") };
                write_private(&lab.config.paid.backup_dir.join(name), text);
            }
            for (name, text) in ["passes.json", "blocked.json", "removed.json"].iter().zip(state) {
                if let Some(text) = text {
                    write_private(&lab.state(name), text);
                }
            }
            assert_eq!(lost(&lab.config.paid), Ok(!starts), "case {number}");
            if number == 0 {
                assert!(check(&lab.config.paid).unwrap_err().contains("numbered and daily copies"));
            }
            let crate::config::Config { url, paid, limits, .. } = &lab.config;
            let relay = crate::relay::Relay::load(url, paid, limits, lab.world.machine(), Node::default());
            assert_eq!(relay.is_ok(), starts, "case {number}");
        }
    }

    #[test]
    fn a_check_names_the_damaged_entry_and_changes_nothing() {
        let [one, other] = [1, 2].map(|n| Signer::new(n).public());
        let entry = |key: &str, hosts: &str, bound: &str| {
            format!(r#""{key}":{{"expires":1,"revoked":false,"hosts":[{hosts}],"pending":null{bound}}}"#)
        };
        let good = entry(&one, r#""8.8.8.8""#, "");
        let bound = r#","bound_invoice":"aa""#;
        let quoted = |hash: &str, sats: u64, length: u64| {
            let quote =
                Invoice { operator: "o".into(), hash: hash.into(), invoice: "i".into(), sats, length };
            let pass = Pass { pending: Some(quote), ..Pass::default() };
            serde_json::to_string(&Book::from([(other.clone(), pass)])).unwrap()
        };
        for (name, text, named) in [
            ("passes.json", format!("{{{good}}}"), None),
            ("passes.json", format!(r#"{{{good},"{other}":{{"expires":"soon"}}}}"#), Some(other.as_str())),
            ("passes.json", format!("{{{good},{}}}", entry("nobody", "", "")), Some("nobody")),
            ("passes.json", format!("{{{good},{}}}", entry(&other, r#""a b""#, "")), Some(&other)),
            (
                "passes.json",
                format!("{{{},{}}}", entry(&one, "", bound), entry(&other, "", bound)),
                Some(&other),
            ),
            ("passes.json", quoted(&"ab".repeat(32), 1, 1), None),
            ("passes.json", quoted(&"ab".repeat(32), 0, 1), Some(&other)),
            ("passes.json", quoted(&"ab".repeat(32), 1, 0), Some(&other)),
            ("passes.json", quoted(&"ab".repeat(31), 1, 1), Some(&other)),
            ("passes.json", quoted(&"AB".repeat(32), 1, 1), Some(&other)),
            ("passes.json", "{".into(), Some("passes.json")),
            ("blocked.json", r#"["a b"]"#.into(), Some("a b")),
            ("removed.json", format!(r#"{{"{other}":["a b"]}}"#), Some(&other)),
            ("missing.json", "{}".into(), Some("missing.json")),
            ("starts.json", "{}".into(), Some("starts.json")),
        ] {
            let lab = Lab::new();
            write_private(&lab.state(name), &text);
            let said = lab.config.check_state();
            assert_eq!(said.is_err(), named.is_some(), "{text}");
            assert!(said.err().is_none_or(|said| said.contains(named.unwrap())), "{text}");
            let crate::config::Config { url, paid, limits, .. } = &lab.config;
            if named.is_some() {
                let relay =
                    crate::relay::Relay::load(url, paid, limits, lab.world.machine(), Node::default());
                assert!(relay.is_err(), "{text}");
            }
            let left: Vec<_> = fs::read_dir(&lab.config.paid.state_dir).unwrap().flatten().collect();
            assert_eq!((left.len(), fs::read_to_string(lab.state(name)).unwrap()), (1, text));
        }
        let lab = Lab::new();
        write_private(&lab.config.paid.backup_dir.join(NEWEST), "{");
        write_private(&lab.config.paid.backup_dir.join("ledger-00000000000000000001.json"), "{");
        assert_eq!(lab.config.check_state(), Err(LOST.into()));
    }

    #[test]
    fn a_file_is_written_and_read_in_one_piece_however_many_records_it_has() {
        struct Counted<T>(T, usize);
        impl Write for Counted<Vec<u8>> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.1 += 1;
                self.0.write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl Read for Counted<&[u8]> {
            fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
                self.1 += 1;
                self.0.read(bytes)
            }
        }
        for records in [1, 1000] {
            let book: Book = (0..records).map(|n| (format!("{n:064x}"), Pass::default())).collect();
            let mut file = Counted(Vec::new(), 0);
            put(&mut file, &book).unwrap();
            assert_eq!(file.1, 1);
            let mut stored = Counted(file.0.as_slice(), 0);
            assert_eq!(get::<Book>(&mut stored), Ok(book));
            // The buffer grows a few times when nobody says how long the file is.
            assert!(stored.1 < 40, "{}", stored.1);
        }
    }

    #[test]
    fn copies_rotate_and_removals_travel_with_them() {
        let lab = Lab::new();
        let dir = &lab.config.paid.backup_dir;
        let snapshot = Snapshot { passes: Arc::default(), blocked: Arc::default() };
        let mut removed = Removed::new();
        let numbers = |kind| copies(dir, kind).unwrap().iter().map(|(n, _)| *n).collect::<Vec<_>>();
        copy(dir, &snapshot, &removed, 3).unwrap();
        assert!(numbers("removed-").is_empty());
        removed.insert(Signer::new(1).public(), ["a.example".into()].into());
        for _ in 0..5 {
            copy(dir, &snapshot, &removed, 3).unwrap();
        }
        assert_eq!((numbers("ledger-"), numbers("removed-")), (vec![4, 5, 6], vec![4, 5, 6]));
        let kept: Removed = load(&dir.join("removed-00000000000000000006.json")).unwrap().unwrap();
        assert_eq!(kept, removed);
    }

    #[tokio::test]
    async fn quick_restarts_leave_the_copies_of_the_last_days() {
        let lab = Lab::new();
        let dir = &lab.config.paid.backup_dir;
        let (keep, days) = (lab.config.limits.backup_keep, lab.config.limits.backup_days as u64);
        let first = crate::testing::NOW / 86400;
        let future = first + days + 10;
        let future = dir.join(format!("{DAILY}{future:020}.json"));
        let mut saved = Vec::new();
        for day in 0..days + 2 {
            for start in 0..=keep as u64 {
                let relay = lab.relay(Node::default());
                let pass = Pass { expires: day * 100 + start, ..Pass::default() };
                relay.update(&Signer::new(1).public(), |_, _| Ok(pass)).await.unwrap();
                relay.copy().await.unwrap();
            }
            if day == 0 {
                saved = fs::read(dir.join(format!("{DAILY}{first:020}.json"))).unwrap();
                write_private(&future, &saved);
            }
            lab.world.now.fetch_add(86400, std::sync::atomic::Ordering::Relaxed);
        }
        assert_eq!(fs::read(&future).unwrap(), saved);
        let mut kept = copies(dir, DAILY).unwrap();
        assert_eq!(kept.pop().unwrap().1, future);
        assert_eq!(
            kept.iter().map(|(n, _)| *n - first).collect::<Vec<_>>(),
            (2..days + 2).collect::<Vec<_>>()
        );
        for (day, path) in kept {
            // It is the day's first.
            let copy: Newest = load(&path).unwrap().unwrap();
            assert_eq!(copy.passes.values().next().unwrap().expires, (day - first) * 100);
        }
        // Every numbered copy is of the last day.
        for (_, path) in copies(dir, "ledger-").unwrap() {
            let copy: Snapshot = load(&path).unwrap().unwrap();
            assert!(copy.passes.values().next().unwrap().expires > (days + 1) * 100);
        }
    }

    #[test]
    fn files_of_the_live_relay_open_and_open_there_again() {
        // `tests/live/README.md` says how the live version wrote these files.
        let live = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/live");
        let lab = Lab::new();
        let mut kept = Vec::new();
        for name in ["passes.json", "blocked.json", "missing.json"] {
            let bytes = fs::read(live.join(name)).unwrap();
            write_private(&lab.state(name), &bytes);
            kept.push(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap());
        }
        let copied = "ledger-00000000000000000001.json";
        write_private(&lab.config.paid.backup_dir.join(copied), fs::read(live.join(copied)).unwrap());
        let relay = lab.relay(Node::default());
        let state = crate::relay::held(&relay.state);
        assert_eq!(serde_json::to_value(&*state.records.passes).unwrap(), kept[0]);
        assert_eq!(serde_json::to_value(&*state.records.blocked).unwrap(), kept[1]);
        assert_eq!(serde_json::to_value(&*state.records.missing).unwrap(), kept[2]);
        let snapshot: Snapshot = load(&lab.config.paid.backup_dir.join(copied)).unwrap().unwrap();
        assert_eq!(snapshot.passes, state.records.passes);

        // What this version writes keeps to the members the earlier readers know.
        for pass in serde_json::to_value(&*state.records.passes).unwrap().as_object().unwrap().values() {
            let members = |value: &serde_json::Value| -> BTreeSet<String> {
                value.as_object().into_iter().flatten().map(|(name, _)| name.clone()).collect()
            };
            let known = ["expires", "revoked", "hosts", "pending", "bound_invoice"].map(str::to_owned).into();
            assert!(members(pass).is_subset(&known));
            let known = ["operator", "hash", "invoice", "sats", "length"].map(str::to_owned).into();
            assert!(members(&pass["pending"]).is_subset(&known));
        }
    }
}
