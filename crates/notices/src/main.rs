//! Writes `crates/relay/THIRD-PARTY-NOTICES.txt`: every crate linked into the relay, with the licence files
//! of its own package. A crate that names a licence and packages no text gets the standard text from
//! another linked crate, and one with neither fails.
//!
//!     cargo run --locked -p notices              write the file
//!     cargo run --locked -p notices -- --check   fail when the committed one is out of date

use serde_json::Value;
use std::{
    collections::BTreeSet,
    error::Error,
    fmt::Write,
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
};

const PROGRAM: &str = "paid-tcp-relay";
const OUTPUT: &str = "crates/relay/THIRD-PARTY-NOTICES.txt";
/// Every target the flake builds the relay for.
const TARGETS: [&str; 5] = [
    "x86_64-unknown-linux-musl",
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
];
/// Linked in, and no crate.
const EXTRAS: [(&str, &str); 2] =
    [("The Rust standard library", "rust-std.txt"), ("musl, in the static Linux binary", "musl.txt")];

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn cargo(arguments: &[&str]) -> Result<String> {
    let cargo = std::env::var_os("CARGO").unwrap_or("cargo".into());
    let output = Command::new(cargo).args(arguments).current_dir(root()).stderr(Stdio::inherit()).output()?;
    if !output.status.success() {
        return Err(format!("cargo {} failed", arguments[0]).into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

/// Name and version of every crate linked into the relay, without the ones that only build it.
fn linked() -> Result<BTreeSet<(String, String)>> {
    let mut found = BTreeSet::new();
    for target in TARGETS {
        let edges = ["--edges", "normal,no-proc-macro", "--prefix", "none", "--format", "{p}"];
        let tree =
            cargo(&[&["tree", "--locked", "--package", PROGRAM, "--target", target], &edges[..]].concat())?;
        for line in tree.lines() {
            let mut words = line.split_whitespace();
            if let (Some(name), Some(version)) = (words.next(), words.next()) {
                found.insert((name.to_owned(), version.trim_start_matches('v').to_owned()));
            }
        }
    }
    Ok(found)
}

fn is_licence(name: &str) -> bool {
    let name = name.to_lowercase();
    ["license", "licence", "unlicense", "unlicence", "copying", "copyright", "notice"]
        .iter()
        .filter_map(|word| name.strip_prefix(word))
        .any(|rest| rest.is_empty() || rest.starts_with(['-', '_', '.']))
}

/// The licence files of a package, at its top and beside code it vendors, by their path in it.
fn texts(directory: &Path) -> Result<Vec<(String, String)>> {
    let (mut found, mut folders) = (Vec::new(), vec![directory.to_owned()]);
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                folders.push(entry.path());
            } else if kind.is_file() && is_licence(&entry.file_name().to_string_lossy()) {
                let bytes = fs::read(entry.path())?;
                let text = String::from_utf8_lossy(&bytes);
                let text = text.lines().map(str::trim_end).collect::<Vec<_>>().join("\n");
                let path = entry.path().strip_prefix(directory)?.to_string_lossy().into_owned();
                found.push((path, text.trim_matches('\n').to_owned()));
            }
        }
    }
    found.sort();
    Ok(found)
}

struct Package {
    label: String,
    licence: String,
    /// Who made it, for one whose package holds no licence file.
    makers: String,
    texts: Vec<(String, String)>,
}

fn packages() -> Result<Vec<Package>> {
    let metadata: Value = serde_json::from_str(&cargo(&["metadata", "--locked", "--format-version", "1"])?)?;
    let linked = linked()?;
    let mut packages = Vec::new();
    for package in metadata["packages"].as_array().ok_or("cargo metadata names no packages")? {
        let field = |name: &str| package[name].as_str().unwrap_or_default().to_owned();
        let (name, version) = (field("name"), field("version"));
        let label = format!("{name} {version}");
        if package["source"].is_null() || !linked.contains(&(name, version)) {
            continue;
        }
        let authors = package["authors"].as_array().into_iter().flatten().filter_map(Value::as_str);
        let names: Vec<_> = authors.map(|author| author.split(" <").next().unwrap_or(author)).collect();
        let makers = if names.is_empty() { field("repository") } else { names.join(", ") };
        let manifest = field("manifest_path");
        let directory = Path::new(&manifest).parent().ok_or("a manifest without a directory")?;
        packages.push(Package { label, licence: field("license"), makers, texts: texts(directory)? });
    }
    packages.sort_by(|a, b| a.label.cmp(&b.label));
    Ok(packages)
}

/// A licence's text that names no holder, from any package that has one.
fn standard(packages: &[Package], licence: &str) -> Option<String> {
    let all = packages.iter().flat_map(|package| &package.texts);
    let holds = |(name, text): &&(String, String)| match licence {
        "Apache-2.0" => {
            name.to_lowercase().starts_with("license-apache") && text.contains("[name of copyright owner]")
        }
        "Unlicense" => name == "UNLICENSE",
        _ => false,
    };
    all.clone().find(holds).map(|(_, text)| text.clone())
}

fn generate() -> Result<String> {
    let packages = packages()?;
    // Each distinct text once, spacing aside, with everything it covers.
    let mut sections: Vec<(String, Vec<String>, String)> = Vec::new();
    for package in &packages {
        let (mut label, mut texts) = (package.label.clone(), package.texts.clone());
        if texts.is_empty() {
            let mut options = package.licence.split([' ', '/']);
            let text = options.find_map(|licence| standard(&packages, licence));
            texts.push((
                String::new(),
                text.ok_or(format!("{label} has no licence text: {}", package.licence))?,
            ));
            label += &format!(" (its package has no licence file; made by {})", package.makers);
        }
        for (_, text) in texts {
            let key = text.split_whitespace().collect::<Vec<_>>().join(" ");
            match sections.iter_mut().find(|(other, ..)| *other == key) {
                Some((_, users, _)) if users.contains(&label) => {}
                Some((_, users, _)) => users.push(label.clone()),
                None => sections.push((key, vec![label.clone()], text)),
            }
        }
    }
    let mut out = format!(
        "Licence notices for {PROGRAM} and the code in it\n\n{PROGRAM} itself is licensed under MIT or \
         Apache-2.0, at your option; both texts come first.\nIt includes the third-party code listed here, each \
         part under the licence its authors chose.\nWritten by crates/notices from Cargo.lock.\n\n"
    );
    for package in &packages {
        writeln!(out, "  {}: {}", package.label, package.licence)?;
    }
    for (name, _) in EXTRAS {
        writeln!(out, "  {name}")?;
    }
    let mut section = |title: &str, text: &str| {
        let rule = "=".repeat(78);
        writeln!(out, "\n{rule}\n{title}\n{rule}\n\n{}", text.trim_matches('\n'))
    };
    for name in ["LICENSE-MIT", "LICENSE-APACHE"] {
        section(&format!("{PROGRAM}, {name}"), &fs::read_to_string(root().join(name))?)?;
    }
    for (name, file) in EXTRAS {
        section(name, &fs::read_to_string(root().join("crates/notices/licenses").join(file))?)?;
    }
    for (_, users, text) in &sections {
        section(&users.join("\n"), text)?;
    }
    Ok(out)
}

fn run() -> Result<()> {
    let (path, text) = (root().join(OUTPUT), generate()?);
    match std::env::args().nth(1).as_deref() {
        None => fs::write(path, text)?,
        Some("--check") if fs::read_to_string(path).unwrap_or_default() == text => {}
        Some("--check") => return Err(format!("{OUTPUT} is out of date; run cargo run -p notices").into()),
        Some(other) => return Err(format!("unknown option {other}").into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("notices: {error}");
            ExitCode::FAILURE
        }
    }
}
