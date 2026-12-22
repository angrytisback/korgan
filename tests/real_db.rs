//! Tests against a real PostgreSQL server.
//!
//! They are `#[ignore]`d so a plain `cargo test` never silently "passes"
//! without a database. Run them with:
//!
//! ```text
//! KORGAN_TEST_DATABASE_URL=postgres://user:pass@localhost:5432/postgres \
//!     cargo test --test real_db -- --ignored
//! ```
//!
//! The URL must point at a server where the user may `CREATE DATABASE`; every
//! test works in its own throw-away database.

use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgConnection, PgPool};
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TestDb {
    pool: PgPool,
    admin_url: String,
    name: String,
}

impl TestDb {
    async fn create() -> Result<Self, Box<dyn std::error::Error>> {
        let admin_url = std::env::var("KORGAN_TEST_DATABASE_URL")
            .map_err(|_| "KORGAN_TEST_DATABASE_URL is not set")?;
        let name = format!("korgan_test_{}", Uuid::new_v4().simple());
        let mut admin = PgConnection::connect(&admin_url).await?;
        // SAFE: `name` is "korgan_test_" + a UUID in hex; no external input.
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&mut admin)
            .await?;
        admin.close().await?;

        let (base, _) = admin_url
            .rsplit_once('/')
            .ok_or("KORGAN_TEST_DATABASE_URL has no database component")?;
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(&format!("{base}/{name}"))
            .await?;
        Ok(Self {
            pool,
            admin_url,
            name,
        })
    }

    async fn drop_db(self) -> TestResult {
        self.pool.close().await;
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

async fn table_exists(pool: &PgPool, table: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(format!("public.{table}"))
        .fetch_one(pool)
        .await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn embedded_migrations_apply_to_an_empty_database_and_are_idempotent() -> TestResult {
    let db = TestDb::create().await?;

    korgan::bootstrap::run_migrations(&db.pool).await?;
    for table in ["users", "sessions", "audit_logs", "passkeys"] {
        assert!(table_exists(&db.pool, table).await?, "{table} missing");
    }

    // A second run is a no-op.
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let applied: i64 = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(
        applied as usize,
        korgan::bootstrap::MIGRATOR.migrations.len()
    );

    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn concurrent_migration_runs_are_serialized_by_the_advisory_lock() -> TestResult {
    let db = TestDb::create().await?;

    // Several replicas booting at once must all succeed (HA rollout).
    let runs: Vec<_> = (0..4)
        .map(|_| {
            let pool = db.pool.clone();
            tokio::spawn(async move { korgan::bootstrap::run_migrations(&pool).await })
        })
        .collect();
    for run in runs {
        run.await??;
    }
    assert!(table_exists(&db.pool, "users").await?);

    db.drop_db().await
}

// ---------------------------------------------------------------------------
// Audit outbox
// ---------------------------------------------------------------------------

use korgan::adapters::outbound::postgres::PostgresAuditLogRepository;
use korgan::domain::entities::{AuditEventStatus, AuditLog};
use korgan::domain::value_objects::RequestId;
use korgan::ports::repositories::{AuditLogRepository, AuditOutbox};

fn entry(n: u32) -> AuditLog {
    AuditLog::new(
        None,
        None,
        None,
        RequestId::new(),
        "outbox.test",
        AuditEventStatus::Success,
        serde_json::json!({ "n": n }),
    )
}

/// The chain must start at genesis and every entry must link to its predecessor.
async fn assert_chain_valid(repo: &PostgresAuditLogRepository, expected: usize) -> TestResult {
    let all = repo.list_all_chronological().await?;
    assert_eq!(all.len(), expected, "unexpected number of chained entries");
    let mut prev: Option<String> = None;
    for item in &all {
        assert!(
            item.verify_integrity(prev.as_deref()),
            "chain broken at {}",
            item.id
        );
        prev = item.entry_hash.clone();
    }
    Ok(())
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn outbox_chains_every_entry_exactly_once_under_concurrency() -> TestResult {
    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let repo = std::sync::Arc::new(PostgresAuditLogRepository::new(db.pool.clone()));

    // 6 producers x 10 entries, racing with 4 drainers.
    let producers: Vec<_> = (0..6u32)
        .map(|p| {
            let repo = repo.clone();
            tokio::spawn(async move {
                for i in 0..10u32 {
                    repo.enqueue(&entry(p * 10 + i)).await?;
                }
                Ok::<(), korgan::ports::errors::PortError>(())
            })
        })
        .collect();
    let drainers: Vec<_> = (0..4)
        .map(|_| {
            let repo = repo.clone();
            tokio::spawn(async move {
                for _ in 0..40 {
                    repo.drain(7).await?;
                    tokio::task::yield_now().await;
                }
                Ok::<(), korgan::ports::errors::PortError>(())
            })
        })
        .collect();
    for task in producers {
        task.await??;
    }
    for task in drainers {
        task.await??;
    }
    while repo.pending().await? > 0 {
        repo.drain(50).await?;
    }

    assert_eq!(repo.pending().await?, 0);
    assert_chain_valid(&repo, 60).await?;
    let distinct: i64 = sqlx::query_scalar("SELECT count(DISTINCT id) FROM audit_logs")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(distinct, 60, "an entry was chained twice or lost");

    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn outbox_entries_survive_a_restart_and_extend_an_existing_chain() -> TestResult {
    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;

    // Existing chain written through the classic path.
    let classic = PostgresAuditLogRepository::new(db.pool.clone());
    let mut first = entry(0);
    classic.append_and_chain(&mut first).await?;

    // "Process A" enqueues and dies before draining; nothing is held in memory.
    {
        let repo_a = PostgresAuditLogRepository::new(db.pool.clone());
        repo_a.enqueue(&entry(1)).await?;
        repo_a.enqueue(&entry(2)).await?;
    }

    // "Process B" finds the queued entries and appends them to the chain.
    let repo_b = PostgresAuditLogRepository::new(db.pool.clone());
    assert_eq!(repo_b.pending().await?, 2);
    assert_eq!(repo_b.drain(100).await?, 2);
    assert_eq!(
        repo_b.drain(100).await?,
        0,
        "drain must be a no-op once empty"
    );
    assert_chain_valid(&repo_b, 3).await?;

    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn malformed_outbox_rows_are_quarantined_and_do_not_block_the_queue() -> TestResult {
    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let repo = PostgresAuditLogRepository::new(db.pool.clone());

    sqlx::query("INSERT INTO audit_outbox (payload) VALUES ($1)")
        .bind(serde_json::json!({ "not": "an audit entry" }))
        .execute(&db.pool)
        .await?;
    repo.enqueue(&entry(1)).await?;

    // The worker stops at the first result below its batch size, so a batch of nothing but
    // malformed entries has to count as full. Otherwise the rest would wait for the next poll.
    assert_eq!(
        repo.drain(1).await?,
        1,
        "the malformed entry left the queue"
    );
    assert_eq!(repo.pending().await?, 1);
    assert_eq!(repo.drain(1).await?, 1, "the valid entry must be chained");
    assert_eq!(repo.pending().await?, 0);
    let quarantined: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_outbox WHERE quarantined_at IS NOT NULL")
            .fetch_one(&db.pool)
            .await?;
    assert_eq!(
        quarantined, 1,
        "the malformed row must be kept, not deleted"
    );
    assert_chain_valid(&repo, 1).await?;

    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn event_bus_and_worker_deliver_audit_events_end_to_end() -> TestResult {
    use korgan::adapters::outbound::mail::ConsoleMailProvider;
    use korgan::application::workers::{EventBus, EventWorker};

    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let repo = std::sync::Arc::new(PostgresAuditLogRepository::new(db.pool.clone()));

    // A queue of capacity 1 would drop almost everything without the outbox.
    let (bus, rx) = EventBus::new(1);
    let bus = bus.with_audit_outbox(repo.clone());
    let worker = EventWorker::new(
        rx,
        std::sync::Arc::new(ConsoleMailProvider::new("noreply@example.test")),
        repo.clone(),
        "https://example.test".to_owned(),
    )
    .with_audit_outbox(
        repo.clone(),
        bus.audit_outbox_wake(),
        25,
        std::time::Duration::from_millis(200),
    );
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(worker.run(stop_rx));

    let producers: Vec<_> = (0..5u32)
        .map(|p| {
            let bus = bus.clone();
            tokio::spawn(async move {
                for i in 0..10u32 {
                    bus.record_audit(entry(p * 10 + i)).await;
                }
            })
        })
        .collect();
    for task in producers {
        task.await?;
    }

    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if repo.count_all().await.unwrap_or(0) == 50 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .map_err(|_| "audit entries were not all chained in time")?;

    stop_tx.send(true)?;
    handle.await?;
    assert_eq!(repo.pending().await?, 0);
    assert_chain_valid(&repo, 50).await?;

    db.drop_db().await
}

// ---------------------------------------------------------------------------
// Repositories on a real database + atomic "state change + audit" unit of work
// ---------------------------------------------------------------------------

use korgan::adapters::outbound::postgres::{
    PostgresSessionRepository, PostgresUnitOfWork, PostgresUserRepository,
};
use korgan::application::error::AppError;
use korgan::application::workers::EventBus;
use korgan::domain::entities::{Session, User};
use korgan::domain::value_objects::{EmailAddress, PasswordHash, UserId, Username};
use korgan::ports::errors::PortError;
use korgan::ports::repositories::{SessionRepository, UserRepository};

const DUMMY_HASH: &str = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgqlndPqnRMg";
const DUMMY_HASH_UPGRADED: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$RdescudvJCsgqlndPqnRMg";

fn new_user(n: u32) -> Result<User, Box<dyn std::error::Error>> {
    Ok(User::new(
        EmailAddress::parse(format!("real{n}@example.com"))?,
        Some(Username::new(format!("real{n}"))?),
        PasswordHash::new(DUMMY_HASH)?,
    ))
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn user_and_session_repositories_work_on_a_real_database() -> TestResult {
    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let users = PostgresUserRepository::new(db.pool.clone());
    let sessions = PostgresSessionRepository::new(db.pool.clone());

    let mut user = new_user(1)?;
    users.create(&user).await?;
    let found = users
        .find_by_email(&user.email)
        .await?
        .ok_or("user missing")?;
    assert_eq!(found.id, user.id);

    user.status = korgan::domain::entities::AccountStatus::Active;
    users.update(&user).await?;
    assert!(users.find_by_id(&user.id).await?.is_some());

    // Uses the repository's own transaction (savepoint-capable path).
    users
        .update_password(&user.id, &PasswordHash::new(DUMMY_HASH)?, 5)
        .await?;

    let session = Session::new(
        user.id,
        "hash".to_owned(),
        std::net::IpAddr::from([127, 0, 0, 1]),
        None,
        None,
        chrono::Duration::hours(1),
    );
    sessions.create(&session).await?;
    assert!(sessions.find_by_id(&session.id).await?.is_some());

    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn an_exhausted_pool_surfaces_as_service_unavailable_not_an_internal_error() -> TestResult {
    use korgan::ports::PortError;

    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let (base, _) = db
        .admin_url
        .rsplit_once('/')
        .ok_or("admin url has no database component")?;
    // The limit also applies to the first connection, which is slow under emulation.
    let tiny = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(3))
        .connect(&format!("{base}/{}", db.name))
        .await?;
    let users = PostgresUserRepository::new(tiny.clone());

    // Hold the only connection so the repository cannot get one.
    let held = tiny.acquire().await?;
    let result = users.find_by_id(&new_user(31)?.id).await;
    drop(held);

    assert!(
        matches!(result, Err(PortError::ServiceUnavailable { .. })),
        "pool exhaustion is transient and must map to ServiceUnavailable, got {result:?}"
    );
    tiny.close().await;
    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn offset_pagination_is_deterministic_when_timestamps_tie() -> TestResult {
    use std::collections::HashSet;

    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let users = PostgresUserRepository::new(db.pool.clone());

    // A bulk import commits many rows with one `created_at`; paging must still walk each exactly once.
    let created_at = chrono::Utc::now();
    let mut expected = HashSet::new();
    for n in 100..105 {
        let mut user = new_user(n)?;
        user.created_at = created_at;
        expected.insert(user.id);
        users.create(&user).await?;
    }

    let mut seen = Vec::new();
    for offset in [0_u64, 2, 4] {
        seen.extend(
            users
                .list_paginated(2, offset)
                .await?
                .into_iter()
                .map(|u| u.id),
        );
    }
    let unique: HashSet<_> = seen.iter().copied().collect();
    assert_eq!(seen.len(), 5, "every row appears on exactly one page");
    assert_eq!(unique, expected);

    let again: Vec<_> = users
        .list_paginated(5, 0)
        .await?
        .into_iter()
        .map(|u| u.id)
        .collect();
    assert_eq!(again, seen, "the order must be identical across calls");

    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn find_with_owner_joins_session_and_user_in_one_lookup() -> TestResult {
    use korgan::domain::entities::AccountStatus;
    use korgan::domain::value_objects::SessionId;

    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let users = PostgresUserRepository::new(db.pool.clone());
    let sessions = PostgresSessionRepository::new(db.pool.clone());

    let mut user = new_user(11)?;
    user.status = AccountStatus::Active;
    users.create(&user).await?;
    let session = Session::new(
        user.id,
        "owner-hash".to_owned(),
        std::net::IpAddr::from([127, 0, 0, 1]),
        None,
        None,
        chrono::Duration::hours(1),
    );
    sessions.create(&session).await?;

    // Parity with the two separate lookups the extractor used to run.
    let joined = sessions
        .find_with_owner(&session.id)
        .await?
        .ok_or("session missing")?;
    let plain_session = sessions
        .find_by_id(&session.id)
        .await?
        .ok_or("session missing")?;
    let plain_user = users.find_by_id(&user.id).await?.ok_or("user missing")?;
    assert_eq!(joined.session.id, plain_session.id);
    assert_eq!(joined.session.user_id, plain_session.user_id);
    assert_eq!(joined.session.expires_at, plain_session.expires_at);
    assert_eq!(joined.session.amr, plain_session.amr);
    let owner = joined
        .owner
        .ok_or("the Postgres adapter must join the owner")?;
    assert_eq!(owner.id, plain_user.id);
    assert_eq!(owner.email, plain_user.email);
    assert_eq!(owner.status, plain_user.status);
    assert_eq!(owner.role, plain_user.role);
    assert_eq!(owner.mfa_enabled, plain_user.mfa_enabled);

    // A revoked session is still returned (state is judged by the caller), like `find_by_id`.
    sessions
        .revoke_by_id_and_user_id(&session.id, &user.id, "test")
        .await?;
    let revoked = sessions
        .find_with_owner(&session.id)
        .await?
        .ok_or("revoked session must still be returned")?;
    assert!(revoked.session.revoked_at.is_some());

    // Unknown sessions yield nothing.
    assert!(sessions.find_with_owner(&SessionId::new()).await?.is_none());

    db.drop_db().await
}

/// Compares the two-lookup path with the joined lookup (ADR 0012). Prints timings; asserts
/// nothing about speed because wall-clock thresholds are flaky. Run with `--nocapture`.
#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn bench_auth_lookup_round_trips() -> TestResult {
    use korgan::domain::entities::AccountStatus;
    use std::sync::Arc;
    use std::time::Instant;

    const ITERATIONS: u32 = 2_000;
    const CONCURRENCY: usize = 16;

    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let users = Arc::new(PostgresUserRepository::new(db.pool.clone()));
    let sessions = Arc::new(PostgresSessionRepository::new(db.pool.clone()));

    let mut user = new_user(21)?;
    user.status = AccountStatus::Active;
    users.create(&user).await?;
    let session = Session::new(
        user.id,
        "bench-hash".to_owned(),
        std::net::IpAddr::from([127, 0, 0, 1]),
        None,
        None,
        chrono::Duration::hours(1),
    );
    sessions.create(&session).await?;

    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..CONCURRENCY {
        let (users, sessions) = (users.clone(), sessions.clone());
        let (sid, uid) = (session.id, user.id);
        tasks.push(tokio::spawn(async move {
            for _ in 0..ITERATIONS / 16 {
                sessions.find_by_id(&sid).await?;
                users.find_by_id(&uid).await?;
            }
            Ok::<_, korgan::ports::PortError>(())
        }));
    }
    for task in tasks {
        task.await??;
    }
    let two_lookups = started.elapsed();

    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..CONCURRENCY {
        let sessions = sessions.clone();
        let sid = session.id;
        tasks.push(tokio::spawn(async move {
            for _ in 0..ITERATIONS / 16 {
                sessions.find_with_owner(&sid).await?;
            }
            Ok::<_, korgan::ports::PortError>(())
        }));
    }
    for task in tasks {
        task.await??;
    }
    let one_lookup = started.elapsed();

    // A benchmark's only output is its report.
    #[allow(clippy::print_stderr)]
    {
        eprintln!(
            "auth lookup x{ITERATIONS} on {CONCURRENCY} tasks: two queries {two_lookups:?}, joined query {one_lookup:?}"
        );
    }
    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn set_status_if_is_a_granular_compare_and_set() -> TestResult {
    use korgan::domain::entities::AccountStatus;

    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let users = PostgresUserRepository::new(db.pool.clone());

    let mut user = new_user(7)?;
    user.status = AccountStatus::Active;
    users.create(&user).await?;
    let now = chrono::Utc::now();

    // A concurrent password change lands between the admin's read and write.
    users
        .update_password(&user.id, &PasswordHash::new(DUMMY_HASH)?, 5)
        .await?;

    assert!(
        users
            .set_status_if(
                &user.id,
                AccountStatus::Active,
                AccountStatus::Suspended,
                now
            )
            .await?
    );
    let after = users.find_by_id(&user.id).await?.ok_or("user missing")?;
    assert_eq!(after.status, AccountStatus::Suspended);
    assert!(
        after.password_hash.is_some(),
        "status CAS must not overwrite the concurrently changed password hash"
    );

    // Stale expectation: no row is changed.
    assert!(
        !users
            .set_status_if(
                &user.id,
                AccountStatus::Active,
                AccountStatus::Deactivated,
                now
            )
            .await?
    );
    let still = users.find_by_id(&user.id).await?.ok_or("user missing")?;
    assert_eq!(still.status, AccountStatus::Suspended);

    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn email_verification_and_oauth_activation_are_granular_and_status_guarded() -> TestResult {
    use korgan::domain::entities::AccountStatus;

    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let users = PostgresUserRepository::new(db.pool.clone());
    let now = chrono::Utc::now();

    // 1. Unverified -> verified+active; unrelated columns untouched.
    let mut u1 = new_user(11)?;
    u1.status = AccountStatus::Unverified;
    u1.password_hash = Some(PasswordHash::new(DUMMY_HASH)?);
    users.create(&u1).await?;
    assert!(users.mark_email_verified(&u1.id, now).await?);
    let after = users.find_by_id(&u1.id).await?.ok_or("missing")?;
    assert_eq!(after.status, AccountStatus::Active);
    assert!(after.email_verified_at.is_some());
    assert!(after.password_hash.is_some());

    // 2. A suspended account is never revived by a verification link.
    let mut u2 = new_user(12)?;
    u2.status = AccountStatus::Suspended;
    users.create(&u2).await?;
    assert!(!users.mark_email_verified(&u2.id, now).await?);
    assert_eq!(
        users.find_by_id(&u2.id).await?.ok_or("missing")?.status,
        AccountStatus::Suspended
    );

    // 3. OAuth activation clears the attacker-planted password, only while Unverified.
    let mut u3 = new_user(13)?;
    u3.status = AccountStatus::Unverified;
    u3.password_hash = Some(PasswordHash::new(DUMMY_HASH)?);
    users.create(&u3).await?;
    assert!(users.activate_unverified_for_oauth(&u3.id, now).await?);
    let after = users.find_by_id(&u3.id).await?.ok_or("missing")?;
    assert_eq!(after.status, AccountStatus::Active);
    assert!(after.password_hash.is_none());

    // 4. Banned in the meantime: the takeover defence must not undo the ban.
    let mut u4 = new_user(14)?;
    u4.status = AccountStatus::Suspended;
    u4.password_hash = Some(PasswordHash::new(DUMMY_HASH)?);
    users.create(&u4).await?;
    assert!(!users.activate_unverified_for_oauth(&u4.id, now).await?);
    let after = users.find_by_id(&u4.id).await?.ok_or("missing")?;
    assert_eq!(after.status, AccountStatus::Suspended);
    assert!(after.password_hash.is_some());

    db.drop_db().await
}

/// Builds a bus whose audit entries commit together with the work it wraps.
async fn atomic_bus(
    db: &TestDb,
) -> Result<(EventBus, std::sync::Arc<PostgresAuditLogRepository>), Box<dyn std::error::Error>> {
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let audit = std::sync::Arc::new(PostgresAuditLogRepository::new(db.pool.clone()));
    let (bus, _rx) = EventBus::new(8);
    let bus = bus
        .with_audit_outbox(audit.clone())
        .with_unit_of_work(std::sync::Arc::new(PostgresUnitOfWork::new(
            db.pool.clone(),
        )));
    Ok((bus, audit))
}

async fn user_exists(users: &PostgresUserRepository, user: &User) -> Result<bool, PortError> {
    Ok(users.find_by_id(&user.id).await?.is_some())
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn audited_commits_the_state_change_and_its_audit_entry_together() -> TestResult {
    let db = TestDb::create().await?;
    let (bus, audit) = atomic_bus(&db).await?;
    let users = PostgresUserRepository::new(db.pool.clone());
    let user = new_user(1)?;

    let id: UserId = bus
        .audited(
            async {
                users.create(&user).await?;
                Ok::<_, AppError>(user.id)
            },
            entry(1),
        )
        .await?;

    assert_eq!(id, user.id);
    assert!(user_exists(&users, &user).await?);
    assert_eq!(audit.pending().await?, 1);
    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn audited_rolls_everything_back_when_the_work_fails() -> TestResult {
    let db = TestDb::create().await?;
    let (bus, audit) = atomic_bus(&db).await?;
    let users = PostgresUserRepository::new(db.pool.clone());
    let user = new_user(1)?;

    let result: Result<(), AppError> = bus
        .audited(
            async {
                users.create(&user).await?;
                Err(AppError::Conflict) // fails after the write
            },
            entry(1),
        )
        .await;

    assert!(matches!(result, Err(AppError::Conflict)));
    assert!(
        !user_exists(&users, &user).await?,
        "state change must be rolled back"
    );
    assert_eq!(
        audit.pending().await?,
        0,
        "no audit entry for a failed change"
    );
    db.drop_db().await
}

/// Outbox whose enqueue always fails: the state change must not survive.
struct BrokenOutbox;

#[async_trait::async_trait]
impl korgan::ports::repositories::AuditOutbox for BrokenOutbox {
    async fn enqueue(&self, _entry: &AuditLog) -> Result<(), PortError> {
        Err(PortError::database("outbox down"))
    }
    async fn drain(&self, _limit: u32) -> Result<u32, PortError> {
        Ok(0)
    }
    async fn pending(&self) -> Result<u64, PortError> {
        Ok(0)
    }
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn audited_is_fail_closed_when_the_audit_entry_cannot_be_written() -> TestResult {
    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let (bus, _rx) = EventBus::new(8);
    let bus = bus
        .with_audit_outbox(std::sync::Arc::new(BrokenOutbox))
        .with_unit_of_work(std::sync::Arc::new(PostgresUnitOfWork::new(
            db.pool.clone(),
        )));
    let users = PostgresUserRepository::new(db.pool.clone());
    let user = new_user(1)?;

    let result = bus
        .audited(
            async {
                users.create(&user).await?;
                Ok::<_, AppError>(())
            },
            entry(1),
        )
        .await;

    assert!(result.is_err());
    assert!(
        !user_exists(&users, &user).await?,
        "no audit => no state change"
    );
    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn audited_rolls_back_when_the_caller_is_cancelled() -> TestResult {
    let db = TestDb::create().await?;
    let (bus, audit) = atomic_bus(&db).await?;
    let users = PostgresUserRepository::new(db.pool.clone());
    let user = new_user(1)?;

    // Client disconnect / timeout while the transaction is open.
    let outcome = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        bus.audited(
            async {
                users.create(&user).await?;
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                Ok::<_, AppError>(())
            },
            entry(1),
        ),
    )
    .await;

    assert!(outcome.is_err(), "the call must have been cancelled");
    assert!(!user_exists(&users, &user).await?);
    assert_eq!(audit.pending().await?, 0);
    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn audited_reuses_one_connection_and_scales_under_concurrency() -> TestResult {
    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;

    // A pool of ONE connection: if repository calls inside the unit of work
    // used a second pooled connection they would deadlock.
    let tiny = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect_with(db.pool.connect_options().as_ref().clone())
        .await?;
    let audit = std::sync::Arc::new(PostgresAuditLogRepository::new(tiny.clone()));
    let (bus, _rx) = EventBus::new(8);
    let bus = bus
        .with_audit_outbox(audit.clone())
        .with_unit_of_work(std::sync::Arc::new(PostgresUnitOfWork::new(tiny.clone())));
    let users = std::sync::Arc::new(PostgresUserRepository::new(tiny.clone()));

    let tasks: Vec<_> = (0..20u32)
        .map(|n| {
            let bus = bus.clone();
            let users = users.clone();
            tokio::spawn(async move {
                let user = new_user(n).map_err(|e| {
                    AppError::internal("user", std::io::Error::other(e.to_string()))
                })?;
                bus.audited(
                    async {
                        users.create(&user).await?;
                        Ok::<_, AppError>(())
                    },
                    entry(n),
                )
                .await
            })
        })
        .collect();
    for task in tasks {
        task.await??;
    }

    assert_eq!(audit.pending().await?, 20);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(count, 20);
    tiny.close().await;
    db.drop_db().await
}

// ---------------------------------------------------------------------------
// Benchmark (not a pass/fail test): cost of the audit paths on a real database.
//
//   KORGAN_TEST_DATABASE_URL=... cargo test --release --test real_db \
//       bench_audit_paths -- --ignored --nocapture
// ---------------------------------------------------------------------------

fn percentile(sorted: &[std::time::Duration], p: f64) -> f64 {
    let idx = ((sorted.len() as f64 * p) as usize).min(sorted.len().saturating_sub(1));
    sorted.get(idx).map_or(0.0, |d| d.as_secs_f64() * 1000.0)
}

#[allow(clippy::print_stderr)]
fn report(label: &str, mut samples: Vec<std::time::Duration>, wall: std::time::Duration) {
    samples.sort();
    eprintln!(
        "{label:<46} n={:<5} ops/s={:<8.0} p50={:.2}ms p95={:.2}ms p99={:.2}ms",
        samples.len(),
        samples.len() as f64 / wall.as_secs_f64(),
        percentile(&samples, 0.50),
        percentile(&samples, 0.95),
        percentile(&samples, 0.99),
    );
}

/// Runs `op` `total` times with `concurrency` parallel workers.
async fn measure<F, Fut>(
    total: u32,
    concurrency: u32,
    op: F,
) -> (Vec<std::time::Duration>, std::time::Duration)
where
    F: Fn(u32) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let started = std::time::Instant::now();
    let per_worker = total / concurrency;
    let workers: Vec<_> = (0..concurrency)
        .map(|w| {
            let op = op.clone();
            tokio::spawn(async move {
                let mut samples = Vec::with_capacity(per_worker as usize);
                for i in 0..per_worker {
                    let t0 = std::time::Instant::now();
                    op(w * per_worker + i).await;
                    samples.push(t0.elapsed());
                }
                samples
            })
        })
        .collect();
    let mut all = Vec::new();
    for w in workers {
        if let Ok(samples) = w.await {
            all.extend(samples);
        }
    }
    (all, started.elapsed())
}

#[tokio::test]
#[ignore = "benchmark; needs KORGAN_TEST_DATABASE_URL"]
#[allow(clippy::print_stderr)]
async fn bench_audit_paths() -> TestResult {
    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let audit = std::sync::Arc::new(PostgresAuditLogRepository::new(db.pool.clone()));
    let users = std::sync::Arc::new(PostgresUserRepository::new(db.pool.clone()));
    let (bus, _rx) = EventBus::new(8);
    let bus = bus
        .with_audit_outbox(audit.clone())
        .with_unit_of_work(std::sync::Arc::new(PostgresUnitOfWork::new(
            db.pool.clone(),
        )));

    for concurrency in [1u32, 16] {
        eprintln!("--- concurrency {concurrency} ---");

        // Old path: one transaction + global advisory lock + chaining per event.
        let a = audit.clone();
        let (s, w) = measure(1600, concurrency, move |n| {
            let a = a.clone();
            async move {
                let mut e = entry(n);
                let _ = a.append_and_chain(&mut e).await;
            }
        })
        .await;
        report("legacy append_and_chain (lock+chain per event)", s, w);

        // New path: lock-free INSERT into the outbox.
        let a = audit.clone();
        let (s, w) = measure(1600, concurrency, move |n| {
            let a = a.clone();
            async move {
                let _ = a.enqueue(&entry(n)).await;
            }
        })
        .await;
        report("outbox enqueue (what the request pays)", s, w);

        // State change alone vs state change + atomic audit.
        let u = users.clone();
        let base = 1_000_000 * concurrency;
        let (s, w) = measure(800, concurrency, move |n| {
            let u = u.clone();
            async move {
                let user = match new_user(base + n) {
                    Ok(user) => user,
                    Err(_) => return,
                };
                let _ = u.create(&user).await;
            }
        })
        .await;
        report("create user only (no audit)", s, w);

        let (u, b) = (users.clone(), bus.clone());
        let base = 2_000_000 * concurrency;
        let (s, w) = measure(800, concurrency, move |n| {
            let (u, b) = (u.clone(), b.clone());
            async move {
                let user = match new_user(base + n) {
                    Ok(user) => user,
                    Err(_) => return,
                };
                let _ = b
                    .audited(
                        async {
                            u.create(&user).await?;
                            Ok::<(), AppError>(())
                        },
                        entry(n),
                    )
                    .await;
            }
        })
        .await;
        report("create user + atomic audit (audited)", s, w);
    }

    // Background chaining throughput of the worker side.
    let pending = audit.pending().await?;
    let t0 = std::time::Instant::now();
    while audit.pending().await? > 0 {
        audit.drain(200).await?;
    }
    let secs = t0.elapsed().as_secs_f64();
    eprintln!(
        "--- drain: {pending} queued entries chained in {secs:.2}s = {:.0} entries/s (batch 200, single drainer) ---",
        pending as f64 / secs
    );
    assert_chain_valid(&audit, usize::try_from(audit.count_all().await?)?).await?;

    db.drop_db().await
}

/// Two independent "replicas" (own pools, buses and workers) share one database:
/// both produce and both drain the same outbox concurrently. Every entry must be
/// chained exactly once and the hash chain must stay unbroken.
#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn two_replicas_drain_one_outbox_without_loss_duplication_or_chain_forks() -> TestResult {
    use korgan::adapters::outbound::mail::ConsoleMailProvider;
    use korgan::application::workers::EventWorker;

    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let options = db.pool.connect_options().as_ref().clone();

    struct Replica {
        bus: EventBus,
        stop: tokio::sync::watch::Sender<bool>,
        worker: tokio::task::JoinHandle<()>,
        repo: std::sync::Arc<PostgresAuditLogRepository>,
    }

    async fn start(
        options: &sqlx::postgres::PgConnectOptions,
    ) -> Result<Replica, Box<dyn std::error::Error>> {
        let pool = PgPoolOptions::new()
            .max_connections(6)
            .connect_with(options.clone())
            .await?;
        let repo = std::sync::Arc::new(PostgresAuditLogRepository::new(pool.clone()));
        let (bus, rx) = EventBus::new(8);
        let bus = bus
            .with_audit_outbox(repo.clone())
            .with_unit_of_work(std::sync::Arc::new(PostgresUnitOfWork::new(pool)));
        let worker = EventWorker::new(
            rx,
            std::sync::Arc::new(ConsoleMailProvider::new("noreply@example.test")),
            repo.clone(),
            "https://example.test".to_owned(),
        )
        .with_audit_outbox(
            repo.clone(),
            bus.audit_outbox_wake(),
            13, // small batches force many interleaved drain transactions
            std::time::Duration::from_millis(50),
        );
        let (stop, stop_rx) = tokio::sync::watch::channel(false);
        let worker = tokio::spawn(worker.run(stop_rx));
        Ok(Replica {
            bus,
            stop,
            worker,
            repo,
        })
    }

    let a = start(&options).await?;
    let b = start(&options).await?;

    let mut producers = Vec::new();
    for (replica, offset) in [(&a, 0u32), (&b, 1_000u32)] {
        for p in 0..4u32 {
            let bus = replica.bus.clone();
            producers.push(tokio::spawn(async move {
                for i in 0..25u32 {
                    bus.record_audit(entry(offset + p * 25 + i)).await;
                }
            }));
        }
    }
    for task in producers {
        task.await?;
    }

    // 2 replicas x 4 producers x 25 entries.
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        loop {
            if a.repo.count_all().await.unwrap_or(0) == 200
                && a.repo.pending().await.unwrap_or(1) == 0
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .map_err(|_| "replicas did not chain all entries in time")?;

    for replica in [&a, &b] {
        replica.stop.send(true)?;
    }
    for replica in [a, b] {
        replica.worker.await?;
    }

    let probe = PostgresAuditLogRepository::new(db.pool.clone());
    assert_eq!(probe.pending().await?, 0);
    assert_chain_valid(&probe, 200).await?;
    let distinct: i64 = sqlx::query_scalar("SELECT count(DISTINCT id) FROM audit_logs")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(distinct, 200, "an entry was chained twice or lost");
    let forked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT prev_hash FROM audit_logs GROUP BY prev_hash HAVING count(*) > 1) t",
    )
    .fetch_one(&db.pool)
    .await?;
    assert_eq!(
        forked, 0,
        "two entries share a predecessor: the chain forked"
    );

    db.drop_db().await
}

/// Regression for the READ COMMITTED snapshot race between `rotate_atomic` and
/// `revoke_all_user_sessions`: a rotation that already locked the old row and
/// inserted its successor must not survive a concurrent "log out everywhere".
#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn revoke_all_also_revokes_a_successor_inserted_by_an_in_flight_rotation() -> TestResult {
    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let users = PostgresUserRepository::new(db.pool.clone());
    let sessions = PostgresSessionRepository::new(db.pool.clone());

    let mut user = new_user(77)?;
    user.status = korgan::domain::entities::AccountStatus::Active;
    users.create(&user).await?;

    let old = Session::new(
        user.id,
        "old-hash".to_owned(),
        std::net::IpAddr::from([127, 0, 0, 1]),
        None,
        None,
        chrono::Duration::hours(1),
    );
    sessions.create(&old).await?;

    // Emulate an in-flight rotation: old row locked + successor inserted, uncommitted.
    let mut rotation = db.pool.begin().await?;
    sqlx::query("UPDATE sessions SET is_replaced = true WHERE id = $1")
        .bind(old.id.to_uuid())
        .execute(&mut *rotation)
        .await?;
    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_family_id, refresh_token_hash, ip_address, \
         is_replaced, last_active_at, expires_at, created_at, amr) \
         SELECT $2, user_id, token_family_id, 'successor-hash', ip_address, false, \
                last_active_at, expires_at, NOW(), amr FROM sessions WHERE id = $1",
    )
    .bind(old.id.to_uuid())
    .bind(Uuid::now_v7())
    .execute(&mut *rotation)
    .await?;

    // Concurrent "log out everywhere" blocks on the locked old row.
    let revoker_pool = db.pool.clone();
    let user_id = user.id;
    let revoke = tokio::spawn(async move {
        PostgresSessionRepository::new(revoker_pool)
            .revoke_all_user_sessions(&user_id, None, "race-test")
            .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(
        !revoke.is_finished(),
        "revocation should be waiting on the rotation's row lock"
    );
    rotation.commit().await?;
    revoke.await??;

    let still_active: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user.id.to_uuid())
    .fetch_one(&db.pool)
    .await?;
    assert_eq!(
        still_active, 0,
        "a rotation successor survived revoke_all_user_sessions"
    );

    db.drop_db().await
}

/// `rehash_password` is a compare-and-set: it only replaces the hash it was told to
/// replace, and never writes password history.
#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn rehash_password_is_a_compare_and_set_without_history() -> TestResult {
    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let users = PostgresUserRepository::new(db.pool.clone());

    let user = new_user(88)?;
    users.create(&user).await?;
    let old = user.password_hash.clone().ok_or("hash missing")?;
    let upgraded = PasswordHash::new(DUMMY_HASH_UPGRADED)?;

    // Wrong expectation: nothing changes.
    assert!(
        !users
            .rehash_password(&user.id, &upgraded, &upgraded)
            .await?
    );
    let still_old = users.find_by_id(&user.id).await?.ok_or("user missing")?;
    assert_eq!(still_old.password_hash.as_ref(), Some(&old));

    // Matching expectation: updated exactly once.
    assert!(users.rehash_password(&user.id, &old, &upgraded).await?);
    let now_new = users.find_by_id(&user.id).await?.ok_or("user missing")?;
    assert_eq!(now_new.password_hash.as_ref(), Some(&upgraded));

    // A second attempt with the stale expectation loses (e.g. a concurrent password change).
    assert!(!users.rehash_password(&user.id, &old, &old).await?);
    let history = users.get_password_history(&user.id, 10).await?;
    assert!(
        history.is_empty(),
        "an upgrade must not write password history"
    );

    db.drop_db().await
}

/// Two enrolments that both passed the use case's "no active factor" check must not let
/// the later one overwrite an already-verified factor.
#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn enable_mfa_never_replaces_an_already_verified_factor() -> TestResult {
    use korgan::domain::entities::UserMfa;

    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let users = PostgresUserRepository::new(db.pool.clone());

    let mut user = new_user(99)?;
    user.status = korgan::domain::entities::AccountStatus::Active;
    users.create(&user).await?;

    let mut first = UserMfa::new(
        user.id,
        b"first-secret".to_vec(),
        [1u8; 12],
        vec!["h1".to_owned()],
    );
    first.verified_at = Some(chrono::Utc::now());
    users.enable_mfa(&first).await?;

    let mut second = UserMfa::new(
        user.id,
        b"attacker-secret".to_vec(),
        [2u8; 12],
        vec!["h2".to_owned()],
    );
    second.verified_at = Some(chrono::Utc::now());
    let err = users.enable_mfa(&second).await;
    assert!(
        matches!(err, Err(PortError::Conflict { .. })),
        "replacing a verified factor must be refused, got {err:?}"
    );

    let stored = users.find_mfa(&user.id).await?.ok_or("mfa missing")?;
    assert_eq!(stored.totp_secret_ciphertext, b"first-secret".to_vec());

    // `save_mfa` shares the guarantee: it must not rewrite the verified factor either.
    let mut third = UserMfa::new(
        user.id,
        b"third-secret".to_vec(),
        [3u8; 12],
        vec!["h3".to_owned()],
    );
    third.verified_at = Some(chrono::Utc::now());
    assert!(matches!(
        users.save_mfa(&third).await,
        Err(PortError::Conflict { .. })
    ));
    let stored = users.find_mfa(&user.id).await?.ok_or("mfa missing")?;
    assert_eq!(stored.totp_secret_ciphertext, b"first-secret".to_vec());

    // After an explicit disable a fresh enrolment is allowed again.
    users.delete_mfa(&user.id).await?;
    users.enable_mfa(&second).await?;
    let stored = users.find_mfa(&user.id).await?.ok_or("mfa missing")?;
    assert_eq!(stored.totp_secret_ciphertext, b"attacker-secret".to_vec());

    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn username_lookup_listing_and_admin_presence_queries() -> TestResult {
    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let users = PostgresUserRepository::new(db.pool.clone());

    assert!(!users.has_admin_user().await?);
    assert_eq!(users.count_all().await?, 0);

    let u1 = new_user(201)?;
    let u2 = new_user(202)?;
    let u3 = new_user(203)?;
    for u in [&u1, &u2, &u3] {
        users.create(u).await?;
    }

    let found = users
        .find_by_username(&Username::new("real202")?)
        .await?
        .ok_or("username lookup missed")?;
    assert_eq!(found.id, u2.id);
    assert!(
        users
            .find_by_username(&Username::new("nobody")?)
            .await?
            .is_none()
    );

    // Rename, clear, then conflict and not-found paths.
    users
        .update_username(&u1.id, Some(&Username::new("renamed201")?))
        .await?;
    assert!(
        users
            .find_by_username(&Username::new("renamed201")?)
            .await?
            .is_some()
    );
    users.update_username(&u1.id, None).await?;
    assert!(
        users
            .find_by_id(&u1.id)
            .await?
            .ok_or("user missing")?
            .username
            .is_none()
    );
    let taken = users
        .update_username(&u1.id, Some(&Username::new("real202")?))
        .await;
    assert!(
        matches!(taken, Err(PortError::Conflict { .. })),
        "duplicate username must be a conflict, got {taken:?}"
    );
    let missing = users
        .update_username(&UserId::new(), Some(&Username::new("ghost")?))
        .await;
    assert!(matches!(missing, Err(PortError::NotFound { .. })));

    // Pagination: stable, disjoint pages that together cover every row exactly once.
    assert_eq!(users.count_all().await?, 3);
    let page1 = users.list_paginated(2, 0).await?;
    let page2 = users.list_paginated(2, 2).await?;
    assert_eq!((page1.len(), page2.len()), (2, 1));
    let mut ids: Vec<_> = page1.iter().chain(&page2).map(|u| u.id).collect();
    ids.sort_by_key(|id| id.to_uuid());
    ids.dedup();
    assert_eq!(ids.len(), 3);
    assert!(users.list_paginated(10, 3).await?.is_empty());

    sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
        .bind(u3.id.to_uuid())
        .execute(&db.pool)
        .await?;
    assert!(users.has_admin_user().await?);

    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn failed_login_counter_lockout_and_backup_codes_are_atomic() -> TestResult {
    use korgan::domain::entities::UserMfa;

    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let users = PostgresUserRepository::new(db.pool.clone());

    let mut user = new_user(301)?;
    user.status = korgan::domain::entities::AccountStatus::Active;
    users.create(&user).await?;

    let now = chrono::Utc::now();
    let until = now + chrono::Duration::minutes(15);

    // Sequential: lock engages exactly when the threshold is reached.
    assert_eq!(
        users
            .record_failed_login_atomic(&user.id, 3, until, now)
            .await?,
        (1, None)
    );
    assert_eq!(
        users
            .record_failed_login_atomic(&user.id, 3, until, now)
            .await?,
        (2, None)
    );
    let (attempts, locked) = users
        .record_failed_login_atomic(&user.id, 3, until, now)
        .await?;
    assert_eq!(attempts, 3);
    assert_eq!(
        locked.map(|t| t.timestamp_micros()),
        Some(until.timestamp_micros())
    );

    users.reset_failed_logins(&user.id, now).await?;
    let reset = users.find_by_id(&user.id).await?.ok_or("user missing")?;
    assert_eq!(reset.failed_login_attempts, 0);
    assert!(reset.locked_until.is_none());

    // Concurrent failures never lose an increment.
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let repo = users.clone();
        let id = user.id;
        tasks.push(tokio::spawn(async move {
            repo.record_failed_login_atomic(&id, 1_000, until, now)
                .await
        }));
    }
    for task in tasks {
        task.await??;
    }
    assert_eq!(
        users
            .find_by_id(&user.id)
            .await?
            .ok_or("user missing")?
            .failed_login_attempts,
        12
    );

    let unknown = users
        .record_failed_login_atomic(&UserId::new(), 3, until, now)
        .await;
    assert!(matches!(unknown, Err(PortError::NotFound { .. })));

    // Backup codes: unverified factors consume nothing; a verified code is single-use
    // even when many requests race for it.
    let mut mfa = UserMfa::new(
        user.id,
        b"secret".to_vec(),
        [7u8; 12],
        vec!["code-a".to_owned(), "code-b".to_owned()],
    );
    users.save_mfa(&mfa).await?;
    assert!(!users.consume_backup_code(&user.id, "code-a").await?);
    mfa.verified_at = Some(chrono::Utc::now());
    sqlx::query("UPDATE user_mfa SET verified_at = NOW() WHERE user_id = $1")
        .bind(user.id.to_uuid())
        .execute(&db.pool)
        .await?;

    let mut racers = Vec::new();
    for _ in 0..8 {
        let repo = users.clone();
        let id = user.id;
        racers.push(tokio::spawn(async move {
            repo.consume_backup_code(&id, "code-a").await
        }));
    }
    let mut winners = 0;
    for racer in racers {
        if racer.await?? {
            winners += 1;
        }
    }
    assert_eq!(winners, 1, "a backup code must be consumable exactly once");
    assert!(users.consume_backup_code(&user.id, "code-b").await?);
    assert!(!users.consume_backup_code(&user.id, "code-b").await?);

    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn account_deletion_lifecycle_and_unverified_purge() -> TestResult {
    use korgan::domain::entities::AccountStatus;

    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let users = PostgresUserRepository::new(db.pool.clone());
    let sessions = PostgresSessionRepository::new(db.pool.clone());

    let mut active = new_user(401)?;
    active.status = AccountStatus::Active;
    users.create(&active).await?;
    // Sessions can only be opened for active accounts, so create it up front.
    let session = Session::new(
        active.id,
        "hash".to_owned(),
        std::net::IpAddr::from([127, 0, 0, 1]),
        Some("agent".to_owned()),
        Some("device".to_owned()),
        chrono::Duration::hours(1),
    );
    sessions.create(&session).await?;

    let unverified = new_user(402)?;
    users.create(&unverified).await?;

    let now = chrono::Utc::now();
    let due = now + chrono::Duration::days(7);

    // Only an active account can be scheduled; the second call is a no-op.
    assert!(!users.schedule_deletion(&unverified.id, due, now).await?);
    assert!(users.schedule_deletion(&active.id, due, now).await?);
    assert!(!users.schedule_deletion(&active.id, due, now).await?);
    let pending = users.find_by_id(&active.id).await?.ok_or("user missing")?;
    assert_eq!(pending.status, AccountStatus::PendingDeletion);

    // Cancel inside the grace period restores the account.
    assert!(users.cancel_deletion(&active.id, now).await?);
    assert!(!users.cancel_deletion(&active.id, now).await?);
    assert!(users.schedule_deletion(&active.id, due, now).await?);

    // Not due yet: neither listed nor purgeable.
    assert!(users.find_due_for_deletion(now, 10).await?.is_empty());
    assert!(
        users
            .anonymize_and_purge_user(&active.id, now)
            .await?
            .is_none()
    );

    // Past the grace period cancelling is refused and the account is listed as due.
    let after = due + chrono::Duration::seconds(1);
    assert!(!users.cancel_deletion(&active.id, after).await?);
    assert_eq!(
        users.find_due_for_deletion(after, 10).await?,
        vec![active.id]
    );
    assert!(users.find_due_for_deletion(after, 0).await?.is_empty());

    let purged = users
        .anonymize_and_purge_user(&active.id, after)
        .await?
        .ok_or("due account was not purged")?;
    assert_eq!(purged, vec![session.id]);
    assert!(sessions.find_by_id(&session.id).await?.is_none());
    let anon = users
        .find_by_id(&active.id)
        .await?
        .ok_or("row must remain")?;
    assert_eq!(anon.status, AccountStatus::Deactivated);
    assert!(anon.username.is_none() && anon.password_hash.is_none());
    assert!(anon.email.as_str().ends_with("@anonymized.invalid"));
    assert!(
        users
            .anonymize_and_purge_user(&active.id, after)
            .await?
            .is_none()
    );

    // Unverified purge honours the cut-off and the batch cap, and never touches
    // verified accounts.
    let mut extra = new_user(403)?;
    extra.status = AccountStatus::Unverified;
    users.create(&extra).await?;
    let future = chrono::Utc::now() + chrono::Duration::hours(1);
    assert_eq!(
        users
            .purge_expired_unverified(now - chrono::Duration::days(1), 10)
            .await?,
        0
    );
    assert_eq!(users.purge_expired_unverified(future, 1).await?, 1);
    assert_eq!(users.purge_expired_unverified(future, 10).await?, 1);
    assert_eq!(users.purge_expired_unverified(future, 10).await?, 0);
    assert!(users.find_by_id(&active.id).await?.is_some());

    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn legacy_entries_with_tied_timestamps_verify_and_extend_correctly() -> TestResult {
    use korgan::application::use_cases::admin::{AuditVerificationResult, VerifyAuditChainUseCase};

    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let repo = std::sync::Arc::new(PostgresAuditLogRepository::new(db.pool.clone()));

    // Simulate data written before timestamps were strictly increasing at microsecond
    // precision: many entries chained at the SAME created_at, whose id order is the REVERSE
    // of the chain order (ids ascend with creation, the chain is built from the last one).
    let mut entries: Vec<AuditLog> = (0..40).map(entry).collect();
    let stamp = chrono::DateTime::from_timestamp_micros(1_800_000_000_123_456).ok_or("stamp")?;
    let mut prev: Option<String> = None;
    for e in entries.iter_mut().rev() {
        e.chain_with_timestamp(prev.as_deref(), stamp);
        prev = e.entry_hash.clone();
    }
    let tail_hash = entries.first().and_then(|e| e.entry_hash.clone());
    for e in &entries {
        sqlx::query(
            "INSERT INTO audit_logs (id, user_id, actor_ip, user_agent, request_id, event_type, \
             event_status, metadata, prev_hash, entry_hash, created_at) \
             VALUES ($1, NULL, NULL, NULL, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(e.id.to_uuid())
        .bind(e.request_id.to_uuid())
        .bind(&e.event_type)
        .bind(e.event_status.as_str())
        .bind(&e.metadata)
        .bind(e.prev_hash.as_deref())
        .bind(e.entry_hash.as_deref())
        .bind(e.created_at)
        .execute(&db.pool)
        .await?;
    }

    let verifier = VerifyAuditChainUseCase::new(repo.clone());
    assert_eq!(
        verifier.execute().await?,
        AuditVerificationResult::Valid { verified_count: 40 },
        "a legacy tie group must verify in chain order"
    );

    // New entries must extend the true tail, not whichever tied row has the largest id.
    assert_eq!(repo.find_latest_entry_hash().await?, tail_hash);
    for n in 100..105 {
        repo.enqueue(&entry(n)).await?;
    }
    repo.drain(50).await?;
    assert_eq!(
        verifier.execute().await?,
        AuditVerificationResult::Valid { verified_count: 45 }
    );

    db.drop_db().await
}

#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn sec_krg_sec_21_passkey_update_credential_state_no_uow_deadlock() -> TestResult {
    use chrono::Utc;
    use korgan::adapters::outbound::postgres::{
        PostgresPasskeyRepository, PostgresUnitOfWork, PostgresUserRepository,
    };
    use korgan::application::unit_of_work::UnitOfWork;
    use korgan::domain::entities::{Passkey, User};
    use korgan::domain::value_objects::{EmailAddress, PasskeyId};
    use korgan::ports::PortError;
    use korgan::ports::repositories::{PasskeyRepository, UserRepository};
    use std::sync::Arc;
    use std::time::Duration;

    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;

    let users = PostgresUserRepository::new(db.pool.clone());
    let passkeys = Arc::new(PostgresPasskeyRepository::new(db.pool.clone()));
    let uow = PostgresUnitOfWork::new(db.pool.clone());

    let user = User::new(EmailAddress::parse("sec21@example.com")?, None, None);
    users.create(&user).await?;

    let passkey_id = PasskeyId::new();
    let initial_json = serde_json::json!({ "cred": { "counter": 5 } });
    let pk = Passkey {
        id: passkey_id,
        user_id: user.id,
        credential_id: vec![1, 2, 3, 4],
        passkey_json: initial_json,
        name: "Test Key".to_string(),
        last_used_at: None,
        created_at: Utc::now(),
    };
    passkeys.save(&pk).await?;

    // 1. Missing passkey inside PostgresUnitOfWork::run must return NotFound, not deadlock.
    let missing_id = PasskeyId::new();
    let passkeys_c1 = Arc::clone(&passkeys);
    let res_missing = tokio::time::timeout(
        Duration::from_secs(3),
        uow.run(Box::pin(async move {
            let res = passkeys_c1
                .update_credential_state(
                    &missing_id,
                    &serde_json::json!({ "cred": { "counter": 1 } }),
                    Utc::now(),
                )
                .await;
            assert!(matches!(res, Err(PortError::NotFound { .. })));
            Ok(())
        })),
    )
    .await
    .map_err(|_| "DEADLOCK: update_credential_state(missing) timed out inside UnitOfWork")?;
    res_missing?;

    // 2. Stale/replayed counter inside PostgresUnitOfWork::run must return Conflict, not deadlock.
    let passkeys_c2 = Arc::clone(&passkeys);
    let res_replay = tokio::time::timeout(
        Duration::from_secs(3),
        uow.run(Box::pin(async move {
            let res = passkeys_c2
                .update_credential_state(
                    &passkey_id,
                    &serde_json::json!({ "cred": { "counter": 5 } }),
                    Utc::now(),
                )
                .await;
            assert!(matches!(res, Err(PortError::Conflict { .. })));
            Ok(())
        })),
    )
    .await
    .map_err(|_| "DEADLOCK: update_credential_state(replay) timed out inside UnitOfWork")?;
    res_replay?;

    db.drop_db().await
}

/// KRG-SEC-28: `SessionRepository::update` writes back an entity that was read earlier.
/// A logout or rotation that commits in between must never be undone by it.
#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn sec_28_stale_session_update_never_revives_a_revoked_session() -> TestResult {
    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let users = PostgresUserRepository::new(db.pool.clone());
    let sessions = PostgresSessionRepository::new(db.pool.clone());

    let mut user = new_user(28)?;
    user.status = korgan::domain::entities::AccountStatus::Active;
    users.create(&user).await?;
    let session = Session::new(
        user.id,
        "sec-28-hash".to_owned(),
        std::net::IpAddr::from([127, 0, 0, 1]),
        None,
        None,
        chrono::Duration::hours(1),
    );
    sessions.create(&session).await?;

    // Request A (enable MFA) reads the session...
    let mut stale = sessions
        .find_by_id(&session.id)
        .await?
        .ok_or("session missing")?;
    // ...request B rotates the token and logs the session out...
    sqlx::query("UPDATE sessions SET is_replaced = true WHERE id = $1")
        .bind(session.id.to_uuid())
        .execute(&db.pool)
        .await?;
    sessions
        .revoke_by_id_and_user_id(&session.id, &user.id, "user_logout")
        .await?;
    // ...and A writes its copy back.
    stale.amr.push(std::borrow::Cow::Borrowed("mfa"));
    sessions.update(&stale).await?;

    let stored = sessions
        .find_by_id(&session.id)
        .await?
        .ok_or("session missing")?;
    assert!(stored.revoked_at.is_some(), "the logout was undone");
    assert_eq!(stored.revoke_reason.as_deref(), Some("user_logout"));
    assert!(
        stored.is_replaced,
        "the rotated refresh token is live again"
    );
    assert!(stored.amr.iter().any(|m| m == "mfa"), "the update is kept");

    db.drop_db().await
}

/// KRG-SEC-29: PostgreSQL text cannot hold NUL, so an unfiltered label from a JSON
/// body turned a valid login into a 500.
#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn sec_29_nul_in_the_device_name_does_not_break_session_creation() -> TestResult {
    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let users = PostgresUserRepository::new(db.pool.clone());
    let sessions = PostgresSessionRepository::new(db.pool.clone());
    let mut user = new_user(29)?;
    user.status = korgan::domain::entities::AccountStatus::Active;
    users.create(&user).await?;

    let session = Session::new(
        user.id,
        "sec-29-hash".to_owned(),
        std::net::IpAddr::from([127, 0, 0, 1]),
        None,
        Some("Lap\u{0}top".to_owned()),
        chrono::Duration::hours(1),
    );
    sessions.create(&session).await?;
    let stored = sessions
        .find_by_id(&session.id)
        .await?
        .ok_or("session missing")?;
    assert_eq!(stored.device_name.as_deref(), Some("Laptop"));

    db.drop_db().await
}

/// KRG-SEC-37: an expired lockout has been served. If the counter survived it, a single wrong
/// password would lock the account again for the full duration, over and over.
#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn sec_37_an_expired_lockout_restarts_the_counter() -> TestResult {
    let db = TestDb::create().await?;
    korgan::bootstrap::run_migrations(&db.pool).await?;
    let users = PostgresUserRepository::new(db.pool.clone());
    let mut user = new_user(37)?;
    user.status = korgan::domain::entities::AccountStatus::Active;
    users.create(&user).await?;

    let start = chrono::Utc::now();
    let lockout = chrono::Duration::minutes(15);
    for _ in 0..3 {
        users
            .record_failed_login_atomic(&user.id, 3, start + lockout, start)
            .await?;
    }
    // Still locked: the counter goes on.
    let during = start + chrono::Duration::minutes(5);
    let (attempts, locked) = users
        .record_failed_login_atomic(&user.id, 3, during + lockout, during)
        .await?;
    assert_eq!(attempts, 4);
    assert!(locked.is_some_and(|until| until > during));

    // Expired: 1, 2, and the third failure locks again.
    let after = during + chrono::Duration::minutes(16);
    for expected in [(1, false), (2, false), (3, true)] {
        let (attempts, locked) = users
            .record_failed_login_atomic(&user.id, 3, after + lockout, after)
            .await?;
        assert_eq!((attempts, locked.is_some()), expected);
    }

    db.drop_db().await
}

/// KRG-SEC-42: checking for an administrator and creating one is a single step.
#[tokio::test]
#[ignore = "needs KORGAN_TEST_DATABASE_URL"]
async fn sec_42_concurrent_bootstraps_create_one_administrator() -> TestResult {
    use korgan::adapters::outbound::crypto::Argon2PasswordHasher;
    use korgan::application::error::AppError;
    use korgan::application::use_cases::BootstrapSuperadminUseCase;

    let db = TestDb::create().await?;
    let (bus, _audit) = atomic_bus(&db).await?;
    let use_case = BootstrapSuperadminUseCase::new(
        std::sync::Arc::new(PostgresUserRepository::new(db.pool.clone())),
        std::sync::Arc::new(Argon2PasswordHasher::new(1024, 1, 1)?),
        bus,
    );

    let mut tasks = Vec::new();
    for n in 0..6 {
        let use_case = use_case.clone();
        tasks.push(tokio::spawn(async move {
            use_case
                .execute(&format!("root{n}@example.com"), "SuperSecret123!")
                .await
        }));
    }
    let mut created = 0;
    for task in tasks {
        match task.await? {
            Ok(_) => created += 1,
            Err(AppError::Forbidden) => {}
            Err(other) => return Err(format!("unexpected error {other:?}").into()),
        }
    }
    assert_eq!(created, 1);
    let admins: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE role = 'superadmin'")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(admins, 1);

    db.drop_db().await
}
