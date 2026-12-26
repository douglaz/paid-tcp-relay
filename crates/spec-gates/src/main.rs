//! `spec-gates COMMAND`, run from the repository root. Exit status: 0 for a pass, 1 for a failed
//! check, 2 for a command that could not be run as asked.

use std::path::Path;
use std::process::{Command, ExitCode};

use spec_gates::{GATES, Gate, generate};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["all"] => all(),
        ["gen-fixtures"] => write_fixtures(),
        ["expect-fail", text, program, ref rest @ ..] => expect_fail(text, program, rest),
        [name] => match GATES.iter().find(|gate| gate.0 == name) {
            Some(&(name, guards, gate)) => status(run(name, guards, gate)),
            None => usage(),
        },
        _ => usage(),
    }
}

fn status(passed: bool) -> ExitCode {
    ExitCode::from(u8::from(!passed))
}

fn usage() -> ExitCode {
    let gates: Vec<&str> = GATES.iter().map(|gate| gate.0).collect();
    eprintln!("usage: spec-gates all | {} | gen-fixtures", gates.join(" | "));
    eprintln!("       spec-gates expect-fail TEXT COMMAND [ARGUMENT...]");
    ExitCode::from(2)
}

fn run(name: &str, guards: &str, gate: Gate) -> bool {
    println!("== {name}: {guards}");
    let (checked, failures) = match gate(Path::new(".")) {
        Ok(report) => (report.checked, report.failures),
        Err(problem) => ("nothing could be checked".to_owned(), vec![problem]),
    };
    for failure in &failures {
        println!("FAIL {failure}");
    }
    println!("{checked} | failures: {}\n", failures.len());
    failures.is_empty()
}

/// Every gate runs to completion, so that one failure does not hide another.
fn all() -> ExitCode {
    let results = GATES.map(|(name, guards, gate)| (name, run(name, guards, gate)));
    println!("== summary");
    for (name, passed) in results {
        println!("{}  {name}", if passed { "PASS" } else { "FAIL" });
    }
    status(results.iter().all(|result| result.1))
}

fn write_fixtures() -> ExitCode {
    if !Path::new("fixtures").is_dir() {
        eprintln!("no fixtures/ here: run this from the repository root");
        return ExitCode::from(2);
    }
    for (path, text) in generate::fixtures() {
        let parent = Path::new(&path).parent().expect("a fixture has a directory");
        if let Err(e) = std::fs::create_dir_all(parent).and_then(|()| std::fs::write(&path, text)) {
            eprintln!("{path}: {e}");
            return ExitCode::from(2);
        }
        println!("wrote {path}");
    }
    ExitCode::SUCCESS
}

/// A negative control: the command must exit 1 and print `text`. The text is the point, because
/// a command that crashes fails too, and that proves nothing.
fn expect_fail(text: &str, program: &str, args: &[&str]) -> ExitCode {
    let output = match Command::new(program).args(args).output() {
        Ok(output) => output,
        Err(e) => {
            eprintln!("::error::{program}: {e}");
            return ExitCode::from(2);
        }
    };
    let shown = [output.stdout, output.stderr].map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
    print!("{}{}", shown[0], shown[1]);
    if output.status.code() != Some(1) || !shown.iter().any(|stream| stream.contains(text)) {
        println!("::error::{} from {program}; wanted exit status 1 and the text: {text}", output.status);
        return ExitCode::from(1);
    }
    println!("correctly rejected: {text}");
    ExitCode::SUCCESS
}
