use paid_tcp_relay::{admin, config::Config, machine::Machine, operations, server};
use std::{collections::HashMap, path::Path, process::ExitCode};

const USAGE: &str = "usage:
  paid-tcp-relay serve --config <paid.toml>
  paid-tcp-relay check-config --config <paid.toml>
  paid-tcp-relay admin --config <paid.toml> --action <ACTIONS>
      [--key <hex>] [--destination <host>] [--hash <hex>] [--until <time>] [--paid-at <time>]
  paid-tcp-relay health --config <paid.toml> --probe <live|ready>
  paid-tcp-relay licenses
  paid-tcp-relay --version";

/// The licence texts of this program and of everything linked into it, so that they travel with it.
/// `crates/notices` writes them.
const LICENCES: &str = include_str!("../THIRD-PARTY-NOTICES.txt");

/// A failure whose reason is enough, or a command line that needs the usage beside it.
enum Failure {
    Refused(String),
    Command(admin::Failed),
    Usage(String),
}

fn options(
    arguments: &[String],
    required: &[&str],
    others: &[&str],
) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        let (name, value) = match word.split_once('=') {
            Some((name, value)) => (name, value.to_owned()),
            None => (word.as_str(), words.next().ok_or(format!("{word} needs a value"))?.clone()),
        };
        if !required.contains(&name) && !others.contains(&name) {
            return Err(format!("unknown option {name}"));
        }
        if map.insert(name.to_owned(), value).is_some() {
            return Err(format!("{name} given twice"));
        }
    }
    match required.iter().find(|name| !map.contains_key(**name)) {
        Some(name) => Err(format!("{name} is required")),
        None => Ok(map),
    }
}

async fn run(command: &str, rest: &[String]) -> Result<(), Failure> {
    // The names with `paid-` are the earlier ones, and stay for one release.
    let (required, others): (&[&str], &[&str]) = match command {
        "serve" | "check-config" => (&["--config"], &[]),
        "admin" | "paid-admin" => (&["--config", "--action"], &admin::VALUES),
        "health" | "paid-health" => (&["--config", "--probe"], &[]),
        _ => return Err(Failure::Usage(format!("unknown command {command}"))),
    };
    let mut map = options(rest, required, others).map_err(Failure::Usage)?;
    let path = map.remove("--config").unwrap_or_default();
    let config = Config::load(Path::new(&path)).map_err(Failure::Refused)?;
    let check = || config.check(&Machine::default());
    let result = match command {
        "serve" => match check() {
            Ok(()) => server::serve(config).await,
            Err(error) => Err(error),
        }
        .map_err(|error| format!("{path}: {error}")),
        "check-config" => check()
            .and_then(|()| config.check_state())
            .map(|()| println!("{path} is valid: passes for {}", config.url))
            .map_err(|error| format!("{path}: {error}")),
        "admin" | "paid-admin" => {
            let action = map.remove("--action").unwrap_or_default();
            return admin::run(&config, &action, map).await.map_err(Failure::Command);
        }
        _ => operations::probe(config.paid.readiness_listen, &map["--probe"], &config.limits).await,
    };
    result.map_err(Failure::Refused)
}

fn main() -> ExitCode {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let runtime = match runtime {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("paid-tcp-relay: {error}");
            return ExitCode::from(2);
        }
    };
    let code = runtime.block_on(command_line());
    // A write to a volume that hangs must not keep the program from its end.
    runtime.shutdown_background();
    code
}

async fn command_line() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let usage = USAGE.replace("ACTIONS", &admin::ACTIONS.join("|"));
    let failure = match arguments.split_first() {
        Some((flag, [])) if flag == "--version" || flag == "-V" => {
            println!("paid-tcp-relay {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Some((word, [])) if word == "licenses" => {
            use std::io::Write;
            // A pager or `head` may close the pipe early.
            let _ = std::io::stdout().write_all(LICENCES.as_bytes());
            return ExitCode::SUCCESS;
        }
        Some((word, _)) if word == "--help" || word == "-h" => {
            println!("{usage}");
            return ExitCode::SUCCESS;
        }
        None => Failure::Usage("no command".into()),
        Some((command, rest)) => match run(command, rest).await {
            Ok(()) => return ExitCode::SUCCESS,
            Err(failure) => failure,
        },
    };
    match failure {
        Failure::Refused(error) => eprintln!("paid-tcp-relay: {error}"),
        Failure::Command(failed) => {
            eprintln!("paid-tcp-relay: {}", failed.message);
            return ExitCode::from(failed.why as u8);
        }
        Failure::Usage(error) => eprintln!("paid-tcp-relay: {error}\n{usage}"),
    }
    ExitCode::from(2)
}
