//! Compares the reference documentation with the program, so that a new setting, operation,
//! error code, metric or command cannot be added without being documented.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::process::Command;

use korgan::adapters::inbound::http::openapi::ApiDoc;
use korgan::config::Settings;
use utoipa::OpenApi as _;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const CONFIGURATION: &str = include_str!("../docs/CONFIGURATION.md");
const API_REFERENCE: &str = include_str!("../docs/API_REFERENCE.md");
const INTERNALS: &str = include_str!("../docs/ARCHITECTURE_AND_INTERNALS.md");
const USER_GUIDE: &str = include_str!("../docs/USER_AND_INTEGRATION_GUIDE.md");
const ENV_EXAMPLE: &str = include_str!("../.env.example");
const DEFAULTS: &str = include_str!("../config/default.toml");

/// The tables of the settings. Everything below a section that holds another table is nested.
const SECTIONS: &[&str] = &[
    "SERVER",
    "TELEMETRY",
    "DATABASE",
    "REDIS",
    "CRYPTO",
    "AUTH",
    "MAIL",
    "MAIL__SMTP",
    "MAIL__RESEND",
    "MAIL__SES",
    "HIBP",
    "WORKERS",
    "RATE_LIMIT",
    "OAUTH",
    "OAUTH__GOOGLE",
    "OAUTH__GITHUB",
    "OAUTH__APPLE",
    "WEBAUTHN",
];

/// Asks the program for its settings: an unknown key makes it list the valid ones.
fn settings_of_the_program() -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
    let mut keys = BTreeSet::new();
    for section in SECTIONS {
        // Any value will do for the required settings; loading stops at the unknown key.
        let env = [
            "KORGAN__DATABASE__URL",
            "KORGAN__REDIS__URL",
            "KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM",
            "KORGAN__CRYPTO__AES_MASTER_KEY",
        ]
        .into_iter()
        .map(str::to_owned)
        .chain([format!("KORGAN__{section}__NO_SUCH_KEY")])
        .map(|name| (name, "x".to_owned()))
        .collect::<HashMap<_, _>>();
        let message = match Settings::load_from_env(env) {
            Ok(_) => return Err(format!("{section} accepts unknown keys").into()),
            Err(error) => error.to_string(),
        };
        let (_, listed) = message
            .split_once("expected ")
            .ok_or_else(|| format!("{section}: {message}"))?;
        let listed = listed.split(" for key").next().unwrap_or(listed);
        for key in listed.split('`').skip(1).step_by(2) {
            let key = format!("{section}__{}", key.to_uppercase());
            if !SECTIONS.contains(&key.as_str()) {
                keys.insert(key);
            }
        }
    }
    Ok(keys)
}

/// `(environment variable, default column)` of every row in the settings tables.
fn documented_settings() -> BTreeMap<String, String> {
    CONFIGURATION
        .lines()
        .filter_map(|line| {
            let cells: Vec<&str> = line.split(" | ").collect();
            let name = cells.get(3)?.trim().trim_matches('`');
            let name = name.strip_prefix("KORGAN__")?;
            Some((name.to_owned(), (*cells.get(2)?).to_owned()))
        })
        .collect()
}

#[test]
fn every_setting_is_documented_and_in_the_env_template() -> TestResult {
    let program = settings_of_the_program()?;
    assert!(program.len() > 100, "only {} settings found", program.len());
    let documented: BTreeSet<String> = documented_settings().into_keys().collect();
    assert_eq!(
        program, documented,
        "docs/CONFIGURATION.md and the program differ"
    );

    let aliases = BTreeMap::from([
        ("DATABASE__URL", "DATABASE_URL="),
        ("REDIS__URL", "REDIS_URL="),
        ("MAIL__PROVIDER", "MAIL_PROVIDER="),
        ("HIBP__ENABLED", "HIBP_ENABLED="),
        ("AUTH__TOKEN_DELIVERY_MODE", "TOKEN_DELIVERY_MODE="),
    ]);
    for key in &program {
        let long = format!("KORGAN__{key}=");
        let present = ENV_EXAMPLE.contains(&long)
            || aliases
                .get(key.as_str())
                .is_some_and(|short| ENV_EXAMPLE.contains(short));
        assert!(present, "{long} is missing in .env.example");
    }
    for line in ENV_EXAMPLE.lines() {
        let line = line.trim_start_matches("# ");
        if let Some((key, _)) = line
            .strip_prefix("KORGAN__")
            .and_then(|l| l.split_once('='))
        {
            assert!(
                program.contains(key),
                ".env.example names the unknown {key}"
            );
        }
    }
    Ok(())
}

#[test]
fn documented_defaults_are_the_real_ones() -> TestResult {
    let documented = documented_settings();
    let mut section = String::new();
    let mut checked = 0;
    for line in DEFAULTS.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = name.replace('.', "__").to_uppercase();
            continue;
        }
        let Some((key, value)) = line.split_once(" = ").filter(|_| !line.starts_with('#')) else {
            continue;
        };
        // A comment behind the value; no default contains " #".
        let value = value.split(" #").next().unwrap_or(value).trim();
        let value = value.replace(['"', '[', ']', ' '], "").replace('_', "");
        let key = format!("{section}__{}", key.trim().to_uppercase());
        let shown = documented
            .get(&key)
            .ok_or_else(|| format!("{key} is not documented"))?
            .replace(['`', '_', ' '], "");
        let expected = if value.is_empty() { "empty" } else { &value };
        assert_eq!(shown, expected, "documented default of {key}");
        checked += 1;
    }
    assert!(checked > 60, "only {checked} defaults were compared");
    Ok(())
}

#[test]
fn every_operation_and_error_code_is_in_the_api_reference() -> TestResult {
    let spec = serde_json::to_value(ApiDoc::openapi())?;
    let paths = spec["paths"].as_object().ok_or("no paths")?;
    let mut program = BTreeSet::new();
    for (path, operations) in paths {
        for method in operations.as_object().ok_or("no operations")?.keys() {
            program.insert(format!("{} {path}", method.to_uppercase()));
        }
    }
    let documented: BTreeSet<String> = API_REFERENCE
        .lines()
        .filter_map(|l| l.strip_prefix("### `")?.strip_suffix('`'))
        .map(str::to_owned)
        .collect();
    assert_eq!(program, documented);
    assert!(
        API_REFERENCE.contains(&format!("All {} operations", program.len())),
        "the number of operations in the introduction is wrong"
    );

    let source = include_str!("../src/adapters/inbound/http/error.rs");
    let mut codes = 0;
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    for pair in lines.windows(2) {
        // `ErrorSpec::new(StatusCode::..., "CODE", ...)`, one argument per line.
        if let [first, second] = pair
            && first.starts_with("StatusCode::")
            && let Some(code) = second.strip_prefix('"').and_then(|l| l.strip_suffix("\","))
        {
            assert!(
                API_REFERENCE.contains(&format!("| `{code}` |")),
                "error code {code} is not documented"
            );
            codes += 1;
        }
    }
    assert_eq!(codes, 17, "the error codes were not found in the source");
    Ok(())
}

fn rust_sources(dir: &std::path::Path, out: &mut String) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            rust_sources(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push_str(&std::fs::read_to_string(&path)?);
        }
    }
    Ok(())
}

#[test]
fn every_metric_is_described() -> TestResult {
    let mut source = String::new();
    rust_sources(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut source,
    )?;
    let mut metrics = BTreeSet::new();
    for kind in ["counter!(", "gauge!(", "histogram!("] {
        for (index, _) in source.match_indices(kind) {
            let rest = source.get(index + kind.len()..).unwrap_or_default();
            if let Some(name) = rest.trim_start().strip_prefix('"')
                && let Some((name, _)) = name.split_once('"')
                && name.starts_with("korgan_")
            {
                metrics.insert(name.to_owned());
            }
        }
    }
    assert!(metrics.len() >= 10, "only found {metrics:?}");
    metrics.retain(|name| !INTERNALS.contains(&format!("| `{name}` |")));
    assert!(
        metrics.is_empty(),
        "not described in ARCHITECTURE_AND_INTERNALS.md: {metrics:?}"
    );
    Ok(())
}

#[test]
fn every_command_is_in_the_user_guide() -> TestResult {
    let help = |args: &[&str]| -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let output = Command::new(env!("CARGO_BIN_EXE_korgan"))
            .args(args)
            .arg("--help")
            .output()?;
        let text = String::from_utf8(output.stdout)?;
        Ok(text
            .lines()
            .skip_while(|l| *l != "Commands:")
            .skip(1)
            .take_while(|l| !l.is_empty())
            .filter_map(|l| l.split_whitespace().next())
            .filter(|c| *c != "help")
            .map(str::to_owned)
            .collect())
    };
    let commands = help(&[])?;
    assert_eq!(commands.len(), 4, "{commands:?}");
    for command in commands {
        let below = help(&[&command])?;
        let full = if below.is_empty() {
            vec![format!("korgan {command}")]
        } else {
            below
                .iter()
                .map(|sub| format!("korgan {command} {sub}"))
                .collect()
        };
        for name in full {
            assert!(
                USER_GUIDE.contains(&format!("| `{name}")),
                "`{name}` is not in the user guide"
            );
        }
    }
    Ok(())
}

/// Development passwords and caught e-mails must not be reachable from the network: a port
/// published by Docker without an address is open on every interface, past most firewalls.
#[test]
fn example_containers_are_reachable_from_this_machine_only() {
    let files = [
        include_str!("../docker-compose.yml"),
        include_str!("../README.md"),
    ];
    for file in files {
        let published: Vec<&str> = file
            .lines()
            .map(str::trim)
            .skip_while(|line| *line != "ports:")
            .filter_map(|line| line.strip_prefix("- \"")?.split('"').next())
            .filter(|value| value.ends_with(|c: char| c.is_ascii_digit()) && value.contains(':'))
            .collect();
        assert!(!published.is_empty());
        for port in published {
            assert!(
                port.starts_with("127.0.0.1:"),
                "{port} is open to the network"
            );
        }
    }
}
