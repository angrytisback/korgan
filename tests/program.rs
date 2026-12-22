//! Runs the `korgan` program itself: exit codes, messages, commands, start and stop.
//!
//! The tests marked `#[ignore]` need `KORGAN_TEST_DATABASE_URL` (a server where the user may
//! `CREATE DATABASE`) and `KORGAN_TEST_REDIS_URL`; `make test-real` provides both.

mod common;

use std::path::Path;
use std::process::{Output, Stdio};
use std::time::Duration;

use sqlx::{Connection, PgConnection};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::{Child, Command};
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

// Throwaway keys made for these tests; they are not used anywhere else.
const PEM: &str = "-----BEGIN PRIVATE KEY-----\\nMC4CAQAwBQYDK2VwBCIEIGmqS8Rrsu1ezj6/r3jUR68wWBl0WT1xiexK/QbsuPjc\\n-----END PRIVATE KEY-----";
const AES: &str = "HuMTHVAWMNzc/x36rXRpA73/uCnapkiU78sPinUPZz4=";
const LIMIT: Duration = Duration::from_secs(30);

/// The program with a clean environment and valid settings, in a directory without `.env`.
fn korgan(args: &[&str], database: &str, redis: &str) -> Command {
    let mut command = Command::from(common::program());
    command
        .args(args)
        .current_dir(Path::new(env!("CARGO_TARGET_TMPDIR")))
        .env_clear()
        // Lets coverage tools see the child process, and lets an emulator find its tools.
        .envs(std::env::vars().filter(|(name, _)| name == "LLVM_PROFILE_FILE" || name == "PATH"))
        .env("DATABASE_URL", database)
        .env("REDIS_URL", redis)
        .env("KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM", PEM)
        .env("KORGAN__CRYPTO__AES_MASTER_KEY", AES)
        .env("KORGAN__DATABASE__ACQUIRE_TIMEOUT_SECS", "2")
        .env("KORGAN__TELEMETRY__LOG_FORMAT", "json")
        .env("HIBP_ENABLED", "false")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

/// Settings that point nowhere: port 1 of the local machine is not in use.
fn offline(args: &[&str]) -> Command {
    korgan(
        args,
        "postgres://nobody:none@127.0.0.1:1/none",
        "redis://127.0.0.1:1",
    )
}

async fn finish(command: &mut Command) -> Result<Output, Box<dyn std::error::Error>> {
    Ok(tokio::time::timeout(LIMIT, command.output()).await??)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[tokio::test]
async fn invalid_settings_end_the_program_with_one_clear_line() -> TestResult {
    let output = finish(
        offline(&["serve"])
            .env("KORGAN__AUTH__AUDIENCE", " ")
            .env("KORGAN__REDIS__POOL_SIZE", "0"),
    )
    .await?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        text(&output.stderr).trim(),
        "fatal: invalid configuration: redis.pool_size must be at least 1; auth.audience must not be empty"
    );

    let output = finish(offline(&[]).env("KORGAN__SERVER__PROT", "1")).await?;
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("unknown field `prot`"));
    Ok(())
}

#[tokio::test]
async fn unknown_arguments_and_missing_input_are_refused() -> TestResult {
    let output = finish(&mut offline(&["audit", "repair"])).await?;
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("unrecognized subcommand 'repair'"));

    let output = finish(
        offline(&["bootstrap", "--email", "root@example.com"])
            .env("KORGAN__DATABASE__RUN_MIGRATIONS", "false"),
    )
    .await?;
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("no password was given"));
    Ok(())
}

#[tokio::test]
async fn an_unreachable_database_ends_the_start() -> TestResult {
    let output = finish(&mut offline(&["serve"])).await?;
    assert_eq!(output.status.code(), Some(1));
    let message = text(&output.stderr);
    assert!(message.starts_with("fatal: "), "{message}");
    assert!(
        !message.contains("none@"),
        "credentials in the message: {message}"
    );
    Ok(())
}

struct Database {
    admin_url: String,
    name: String,
    url: String,
}

impl Database {
    async fn create() -> Result<Self, Box<dyn std::error::Error>> {
        let admin_url = std::env::var("KORGAN_TEST_DATABASE_URL")
            .map_err(|_| "KORGAN_TEST_DATABASE_URL is not set")?;
        let name = format!("korgan_test_{}", Uuid::new_v4().simple());
        let (base, _) = admin_url
            .rsplit_once('/')
            .ok_or("KORGAN_TEST_DATABASE_URL has no database component")?;
        let url = format!("{base}/{name}");
        let mut admin = PgConnection::connect(&admin_url).await?;
        // SAFE: `name` is "korgan_test_" + a UUID in hex; no external input.
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&mut admin)
            .await?;
        Ok(Self {
            admin_url,
            name,
            url,
        })
    }

    async fn drop_db(self) -> TestResult {
        let mut admin = PgConnection::connect(&self.admin_url).await?;
        // SAFE: see `create`.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE {} WITH (FORCE)",
            self.name
        )))
        .execute(&mut admin)
        .await?;
        Ok(())
    }
}

/// Reads the log until a line contains `needle` and returns that line.
async fn wait_for_log(
    log: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    needle: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    tokio::time::timeout(LIMIT, async {
        while let Some(line) = log.next_line().await? {
            if line.contains(needle) {
                return Ok(line);
            }
        }
        Err(format!("the program ended before logging `{needle}`").into())
    })
    .await?
}

/// Sends `SIGTERM` with the `kill` command, because the library forbids `unsafe` code.
async fn terminate(child: &Child) -> TestResult {
    let pid = child.id().ok_or("already ended")?.to_string();
    let status = Command::new("kill").args(["-TERM", &pid]).status().await?;
    assert!(status.success());
    Ok(())
}

fn free_port() -> std::io::Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL and KORGAN_TEST_REDIS_URL"]
async fn the_program_serves_runs_its_commands_and_stops_cleanly() -> TestResult {
    let redis =
        std::env::var("KORGAN_TEST_REDIS_URL").map_err(|_| "KORGAN_TEST_REDIS_URL is not set")?;
    let database = Database::create().await?;
    let prefix = format!("test-{}", Uuid::new_v4().simple());
    let run = |args: &[&str]| {
        let mut command = korgan(args, &database.url, &redis);
        command.env("KORGAN__REDIS__KEY_PREFIX", &prefix);
        command
    };

    // The first administrator, with the password from standard input.
    let password = "a long enough passphrase";
    let bootstrap = async || -> Result<Output, Box<dyn std::error::Error>> {
        let mut child = run(&["bootstrap", "--email", "root@example.com"])
            .stdin(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take().ok_or("no stdin")?;
        stdin.write_all(format!("{password}\n").as_bytes()).await?;
        drop(stdin);
        Ok(tokio::time::timeout(LIMIT, child.wait_with_output()).await??)
    };
    let first = bootstrap().await?;
    assert!(first.status.success(), "{}", text(&first.stderr));
    let output = text(&first.stdout) + &text(&first.stderr);
    assert!(!output.contains(password), "the password was printed");
    assert_eq!(
        bootstrap().await?.status.code(),
        Some(1),
        "only one is allowed"
    );

    // Serve on two free ports.
    let (port, metrics) = (free_port()?, free_port()?);
    let mut server = run(&["serve"])
        .env("KORGAN__SERVER__HOST", "127.0.0.1")
        .env("KORGAN__SERVER__PORT", port.to_string())
        .env(
            "KORGAN__SERVER__METRICS_ADDR",
            format!("127.0.0.1:{metrics}"),
        )
        .spawn()?;
    let mut log = BufReader::new(server.stdout.take().ok_or("no stdout")?).lines();
    wait_for_log(&mut log, "metrics listener started").await?;

    let http = reqwest::Client::builder().no_proxy().build()?;
    let base = format!("http://127.0.0.1:{port}");
    let ready = http.get(format!("{base}/health/ready")).send().await?;
    assert_eq!(ready.status(), 200);
    let login = http
        .post(format!("{base}/api/v1/auth/login"))
        .json(&serde_json::json!({"email": "root@example.com", "password": password}))
        .send()
        .await?;
    assert_eq!(login.status(), 200);
    let public = http.get(format!("{base}/metrics")).send().await?;
    assert_eq!(public.status(), 404, "metrics must leave the public port");
    let private = http
        .get(format!("http://127.0.0.1:{metrics}/metrics"))
        .send()
        .await?
        .text()
        .await?;
    assert!(private.contains("korgan_http_requests_total"));

    // The port is taken now, so a second server must give up.
    let second = finish(
        run(&["serve"])
            .env("KORGAN__SERVER__HOST", "127.0.0.1")
            .env("KORGAN__SERVER__PORT", port.to_string()),
    )
    .await?;
    assert_eq!(second.status.code(), Some(1));
    assert!(text(&second.stderr).contains("Address already in use"));

    terminate(&server).await?;
    wait_for_log(&mut log, "korgan stopped").await?;
    let status = tokio::time::timeout(LIMIT, server.wait()).await??;
    assert_eq!(status.code(), Some(0));

    // The remaining commands work on what the server left behind.
    let unlock = finish(&mut run(&["user", "unlock", "--email", "root@example.com"])).await?;
    assert!(unlock.status.success(), "{}", text(&unlock.stderr));
    let unknown = finish(&mut run(&[
        "user",
        "unlock",
        "--email",
        "nobody@example.com",
    ]))
    .await?;
    assert_eq!(unknown.status.code(), Some(1));

    let verify = finish(&mut run(&["audit", "verify"])).await?;
    assert!(verify.status.success(), "{}", text(&verify.stderr));
    assert!(text(&verify.stdout).contains("chain is valid"));

    // Someone with full rights changes an entry behind the program's back.
    let mut admin = PgConnection::connect(&database.url).await?;
    sqlx::raw_sql(
        "ALTER TABLE audit_logs DISABLE TRIGGER USER;
         UPDATE audit_logs SET event_type = 'login_failed' WHERE event_type = 'login_success';",
    )
    .execute(&mut admin)
    .await?;
    admin.close().await?;
    let tampered = finish(&mut run(&["audit", "verify"])).await?;
    assert_eq!(
        tampered.status.code(),
        Some(1),
        "{}",
        text(&tampered.stdout)
    );

    database.drop_db().await
}
