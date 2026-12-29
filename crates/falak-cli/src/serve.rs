//! `falak serve` and `falak dev`.
//!
//! Serves the app from `<dir>` on `127.0.0.1` only, with SQLite in `<dir>/.falak/`:
//!
//! * `data.db`: the app's tables and the identity tables;
//! * `keys.json`: the token signing keys (mode 0600).
//!
//! `dev` also watches the source files and swaps in a freshly built router when the
//! compiled app changes. A change to the data model creates new tables but does not alter
//! existing ones (migrations arrive with T3.6); the server says so.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

use axum::{
    Router,
    extract::Request,
    http::{HeaderValue, header},
    response::IntoResponse,
    routing::get,
};
use falak_auth::{
    identity::{LocalIdentity, Policy},
    keys::LocalKeys,
    store::{Placeholders, SqlStore},
    system::{RandomIds, SystemClock},
    token::{TokenConfig, Verifier},
};
use falak_contracts::{identity::RequestContext, ir::Ir};
use falak_driver_postgres::{PostgresConfig, PostgresDriver};
use falak_driver_sqlite::{SqliteConfig, SqliteDriver};
use falak_federation::{
    AppKey, DEFAULT_MAX_STALENESS_SECS, FederatedAuthenticator, Federation, OfficeConfig,
};
use falak_migrate::{MigrateOptions, migrate};
use falak_runtime_native::{
    NativeDriver, RouterOptions,
    auth_routes::{ResetSink, auth_router},
    context::{Authenticator, TokenAuthenticator},
    create_router_with,
    files::{FileApi, S3Files},
    tenants::{SqliteTenants, TenantRouter},
};
use tower::ServiceExt;

use crate::{project, watch};

/// Seconds a token's expiry may be off because of clock differences.
const LEEWAY_SECS: i64 = 30;

pub fn run(dir: &Path, port: u16, dev: bool) -> Result<u8, String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the async runtime: {e}"))?;
    runtime.block_on(serve(dir.to_path_buf(), port, dev))
}

/// Everything that outlives a rebuild of the app.
#[derive(Clone)]
enum DriverStack {
    Sqlite {
        driver: Arc<SqliteDriver>,
        identity: Arc<LocalIdentity<SqlStore<SqliteDriver>, SystemClock, RandomIds>>,
    },
    Postgres {
        driver: Arc<PostgresDriver>,
        identity: Arc<LocalIdentity<SqlStore<PostgresDriver>, SystemClock, RandomIds>>,
    },
}

#[cfg(feature = "flow")]
#[derive(Clone)]
struct FlowHandle {
    store: Arc<dyn falak_flow_runtime::FlowStore>,
    coordinator: falak_flow_runtime::FlowCoordinator,
    registry: Arc<RwLock<falak_flow_runtime::OperationRegistry>>,
    connectors: Arc<falak_flow_runtime::ConnectorsConfig>,
}

#[derive(Clone)]
struct Stack {
    driver_stack: DriverStack,
    /// Where `tenancy: database` keeps one database file per tenant.
    tenant_dir: PathBuf,
    authenticator: Arc<dyn Authenticator>,
    reset_sink: ResetSink,
    /// Set when the app is enrolled with Falak Office: sign-in is Office's.
    office: Option<Office>,
    /// Set when the app defines `flows/*.yaml` and `--features flow` is enabled.
    #[cfg(feature = "flow")]
    flow: Option<FlowHandle>,
}

#[derive(Clone)]
struct Office {
    fed: Arc<Federation>,
    config: OfficeConfig,
    key: Arc<AppKey>,
    /// One key set fetch at a time when a rotation reaches many requests at once.
    fetching: Arc<tokio::sync::Mutex<()>>,
}

fn request_context() -> RequestContext {
    RequestContext {
        principal: None,
        request_id: "falak-serve".into(),
    }
}

async fn open_stack(dir: &Path, ir: &Ir, dev: bool) -> Result<Stack, String> {
    let data = project::ensure_private_out_dir(dir)?;

    let keys = LocalKeys::load_or_create(&data.join("keys.json"))
        .map_err(|e| format!("cannot load the signing keys: {e}"))?;
    let config = TokenConfig {
        issuer: "falak-local".into(),
        audience: ir.app.name.clone(),
        leeway_secs: LEEWAY_SECS,
    };
    let mut verifier = Verifier::new(config.clone());
    keys.trust_all(&mut verifier);

    let reset_sink: ResetSink = if dev {
        Arc::new(|email, token| {
            eprintln!("[dev] password reset token for {email}: {token}");
        })
    } else {
        // No mail is configured in v1, so the token is dropped rather than logged.
        Arc::new(|_, _| {})
    };

    let scoped = ir.app.tenancy != falak_contracts::ir::Tenancy::None;
    let database_url = std::env::var("DATABASE_URL").ok();
    let is_postgres = database_url
        .as_ref()
        .is_some_and(|url| url.starts_with("postgres://") || url.starts_with("postgresql://"));

    let driver_stack = if is_postgres {
        let pg_url = database_url.unwrap();
        let driver = PostgresDriver::open(PostgresConfig {
            url: pg_url,
            ..PostgresConfig::default()
        })
        .await
        .map_err(|e| format!("cannot open the postgres database: {e}"))?;

        let store = SqlStore::new(driver.clone(), Placeholders::Numbered);
        // The identity tables are made by the owner role when there is one: the runtime
        // role (`falak_app`) owns nothing and cannot create tables.
        match std::env::var("FALAK_MIGRATE_URL") {
            Ok(url) => {
                let owner = PostgresDriver::open(PostgresConfig {
                    url,
                    ..PostgresConfig::default()
                })
                .await
                .map_err(|e| format!("cannot open the migration database: {e}"))?;
                SqlStore::new(owner, Placeholders::Numbered)
                    .migrate()
                    .await
                    .map_err(|e| format!("cannot prepare the identity tables: {e}"))?;
            }
            Err(_) => store
                .migrate()
                .await
                .map_err(|e| format!("cannot prepare the identity tables: {e}"))?,
        }

        let identity = LocalIdentity::new(
            store,
            keys,
            config,
            Policy::default(),
            SystemClock,
            RandomIds,
        );
        let identity = if scoped {
            identity.with_per_user_tenants()
        } else {
            identity
        };
        DriverStack::Postgres {
            driver: Arc::new(driver),
            identity: Arc::new(identity),
        }
    } else {
        let db = data.join("data.db");
        let driver = SqliteDriver::open(SqliteConfig {
            url: format!("sqlite://{}", db.display()),
            ..SqliteConfig::default()
        })
        .await
        .map_err(|e| format!("cannot open the database: {e}"))?;

        let store = SqlStore::new(driver.clone(), Placeholders::Question);
        store
            .migrate()
            .await
            .map_err(|e| format!("cannot prepare the identity tables: {e}"))?;

        let identity = LocalIdentity::new(
            store,
            keys,
            config,
            Policy::default(),
            SystemClock,
            RandomIds,
        );
        let identity = if scoped {
            identity.with_per_user_tenants()
        } else {
            identity
        };
        DriverStack::Sqlite {
            driver: Arc::new(driver),
            identity: Arc::new(identity),
        }
    };

    let office = match crate::office_cmd::load(dir)? {
        Some((config, key)) => {
            if config.app != ir.app.name {
                return Err(format!(
                    "this app is enrolled with Office as `{}` but is named `{}`",
                    config.app, ir.app.name
                ));
            }
            let staleness = env_secs("FALAK_OFFICE_MAX_STALENESS", DEFAULT_MAX_STALENESS_SECS);
            Some(Office {
                fed: Arc::new(Federation::new(&config, staleness)),
                config,
                key: Arc::new(key),
                fetching: Arc::default(),
            })
        }
        None => None,
    };
    let authenticator: Arc<dyn Authenticator> = match &office {
        Some(o) => Arc::new(FederatedAuthenticator(o.fed.clone())),
        None => Arc::new(TokenAuthenticator::new(verifier, SystemClock)),
    };

    Ok(Stack {
        tenant_dir: data.join("tenants"),
        driver_stack,
        authenticator,
        reset_sink,
        office,
        #[cfg(feature = "flow")]
        flow: None,
    })
}

/// Bring the database to this version of the app. The first version creates the tables;
/// a later one applies the planned change. In `falak dev` anything goes, since the data
/// is a scratch copy; in `falak serve` a change that rebuilds, drops or retypes data
/// stops the server and says how to apply it on purpose (`falak migrate apply`).
async fn prepare_tables(stack: &Stack, ir: &Ir, dev: bool) -> Result<(), String> {
    if ir.app.tenancy == falak_contracts::ir::Tenancy::Database {
        // The app's tables live in each tenant's own database, made when the tenant is
        // first seen. This database holds identity only.
        return match &stack.driver_stack {
            DriverStack::Sqlite { .. } => Ok(()),
            DriverStack::Postgres { .. } => Err(
                "`tenancy: database` runs on SQLite and D1, not PostgreSQL. Use `tenancy: row` there"
                    .to_owned(),
            ),
        };
    }
    let ctx = request_context();
    let options = MigrateOptions {
        allow_destructive: dev,
    };
    let result = match &stack.driver_stack {
        DriverStack::Sqlite { driver, .. } => migrate(&**driver, &ctx, ir, options).await,
        DriverStack::Postgres { driver, .. } => {
            // With `FALAK_MIGRATE_URL` the schema is changed by the owner role, and the
            // runtime connects as `falak_app` (no ownership, no BYPASSRLS). The owner's
            // credentials are then needed only here, not by the request path.
            match std::env::var("FALAK_MIGRATE_URL") {
                Ok(url) => match PostgresDriver::open(PostgresConfig {
                    url,
                    ..PostgresConfig::default()
                })
                .await
                {
                    Ok(owner) => migrate(&owner, &ctx, ir, options).await,
                    Err(e) => Err(e),
                },
                Err(_) => migrate(&**driver, &ctx, ir, options).await,
            }
        }
    };
    result
        .map(|_| ())
        .map_err(|e| format!("cannot update the tables: {}", e.public_message()))
}

/// Router options from the environment: file storage when `FALAK_S3_*` is set.
fn options() -> RouterOptions {
    RouterOptions {
        files: S3Files::from_env().map(|f| Arc::new(f) as Arc<dyn FileApi>),
        ..RouterOptions::default()
    }
}

/// The app's own sign-in routes, unless Office does sign-in.
fn local_auth<S: falak_runtime_native::auth_routes::AuthService>(
    federated: bool,
    identity: Arc<S>,
    sink: &ResetSink,
) -> Router {
    if federated {
        Router::new()
    } else {
        auth_router(identity, sink.clone())
    }
}

fn env_secs(name: &str, default: i64) -> i64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

/// Fetch Office's key set at once when a token names a key the app has not seen.
async fn follow_keys(
    axum::extract::State(o): axum::extract::State<Office>,
    req: Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let token = falak_runtime_native::context::bearer_token(req.headers()).map(str::to_owned);
    if let Some(token) = token {
        let t = falak_federation::now();
        if o.fed.wants_jwks_for(&token, t) {
            let _one_at_a_time = o.fetching.lock().await;
            // Another request may have fetched while this one waited.
            if !o.fed.wants_jwks_for(&token, falak_federation::now()) {
                return next.run(req).await;
            }
            let (fed, config) = (o.fed.clone(), o.config.clone());
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(text) = falak_federation::http::fetch_jwks(&config) {
                    let _ = fed.load_jwks(&text, falak_federation::now());
                }
            })
            .await;
        }
    }
    next.run(req).await
}

/// Keep up with Office: once now (so the first request works), then on a timer.
async fn sync_office(o: Office) {
    let every = env_secs("FALAK_OFFICE_SYNC_SECS", 20);
    let mut first = true;
    loop {
        let (fed, config, key) = (o.fed.clone(), o.config.clone(), o.key.clone());
        let result = tokio::task::spawn_blocking(move || {
            falak_federation::http::sync_once(&fed, &config, &key)
        })
        .await;
        match result {
            Ok(Ok(())) if first => eprintln!("office: linked to {}", o.config.office_url),
            Ok(Err(e)) if first => eprintln!("office: not reachable yet ({e})"),
            _ => {}
        }
        first = false;
        tokio::time::sleep(Duration::from_secs(u64::try_from(every).unwrap_or(20))).await;
    }
}

/// The database dialect behind a driver.
fn dialect_of(driver: &dyn NativeDriver) -> falak_core::sql::Dialect {
    match driver.profile().name {
        "postgres" => falak_core::sql::Dialect::Postgres,
        "d1" => falak_core::sql::Dialect::D1,
        _ => falak_core::sql::Dialect::Sqlite,
    }
}

fn poll_every() -> Duration {
    Duration::from_millis(
        std::env::var("FALAK_EVENTS_POLL_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|v| *v >= 10)
            .unwrap_or(500),
    )
}

/// Events (FEDERATION §13): tell Office what this app publishes and consumes, send the
/// outbox to Office in order, and apply what Office delivers. Each loop survives an
/// Office outage: it just tries again. The outbox and inbox are in the app's database, so
/// a restart loses nothing.
async fn run_events(o: Office, driver: Arc<dyn NativeDriver>, ir: Arc<Ir>) {
    let body = falak_federation::events::contract_body(&ir);
    loop {
        let (cfg, key, body) = (o.config.clone(), o.key.clone(), body.clone());
        let done = tokio::task::spawn_blocking(move || {
            falak_federation::http::put_contract(&cfg, &key, &body)
        })
        .await;
        match done {
            Ok(Ok(())) => break,
            Ok(Err(e)) => eprintln!("events: cannot register the contract yet ({e})"),
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    println!("  Events:  contract registered with Office");
    tokio::spawn(relay_loop(o.clone(), driver.clone()));
    if !ir.subscriptions.is_empty() {
        tokio::spawn(consume_loop(o, driver, ir));
    }
}

async fn relay_loop(o: Office, driver: Arc<dyn NativeDriver>) {
    let dialect = dialect_of(&*driver);
    let mut complained = false;
    loop {
        let (cfg, key) = (o.config.clone(), o.key.clone());
        let report = falak_runtime_native::events::relay_once(
            &driver,
            dialect,
            50,
            falak_contracts::support::wall_clock_micros(),
            |row| {
                let body = falak_federation::events::publish_body(&key, &cfg.app, &row);
                let (cfg, key) = (cfg.clone(), key.clone());
                async move {
                    tokio::task::spawn_blocking(move || {
                        falak_federation::http::publish_event(&cfg, &key, &body)
                    })
                    .await
                    .map_err(|e| e.to_string())?
                }
            },
        )
        .await;
        match report {
            Ok(r) if r.stopped.is_some() && !complained => {
                complained = true;
                eprintln!(
                    "events: Office did not take an event yet ({})",
                    r.stopped.unwrap_or_default()
                );
            }
            Ok(r) if r.sent > 0 => complained = false,
            Err(e) => eprintln!("events: relay error: {}", e.public_message()),
            _ => {}
        }
        tokio::time::sleep(poll_every()).await;
    }
}

async fn consume_loop(o: Office, driver: Arc<dyn NativeDriver>, ir: Arc<Ir>) {
    use falak_runtime_native::events::{ApplyError, apply};
    let dialect = dialect_of(&*driver);
    loop {
        let (cfg, key) = (o.config.clone(), o.key.clone());
        let claimed = tokio::task::spawn_blocking(move || {
            falak_federation::http::claim_events(&cfg, &key, 20)
        })
        .await;
        let items = match claimed {
            Ok(Ok(items)) => items,
            _ => {
                tokio::time::sleep(poll_every()).await;
                continue;
            }
        };
        if items.is_empty() {
            tokio::time::sleep(poll_every()).await;
            continue;
        }
        for item in items {
            let Some(seq) = item["seq"].as_i64() else {
                continue;
            };
            // A rotated Office key shows up as an unknown key id: refetch the key set once.
            let mut verified = falak_federation::events::verify_delivery(&item, &o.fed.keys());
            if verified.is_err() {
                let (fed, cfg) = (o.fed.clone(), o.config.clone());
                let _ = tokio::task::spawn_blocking(move || {
                    if let Ok(text) = falak_federation::http::fetch_jwks(&cfg) {
                        let _ = fed.load_jwks(&text, falak_federation::now());
                    }
                })
                .await;
                verified = falak_federation::events::verify_delivery(&item, &o.fed.keys());
            }
            let (outcome, error) = match verified {
                // A forged or altered event is never applied, and never retried.
                Err(e) => ("fail", e),
                Ok(d) => {
                    let now = falak_contracts::support::wall_clock_micros();
                    match apply(&driver, &ir, dialect, &d, now).await {
                        Ok(_) => ("ok", String::new()),
                        Err(ApplyError::Retry(m)) => ("retry", m),
                        Err(ApplyError::Permanent(m)) => ("fail", m),
                    }
                }
            };
            let (cfg, key, error) = (o.config.clone(), o.key.clone(), error);
            // The acknowledgement comes after the handler's transaction has committed. If
            // it is lost, Office delivers again and the inbox recognises the event.
            let _ = tokio::task::spawn_blocking(move || {
                falak_federation::http::ack_event(&cfg, &key, seq, outcome, &error)
            })
            .await;
        }
    }
}

/// The MCP allow-list from `FALAK_MCP_ENTITIES`. An unknown entity name stops the server
/// from offering MCP at all, and says why.
fn mcp_config(ir: &Ir) -> Option<falak_ai::mcp::McpConfig> {
    let list = std::env::var("FALAK_MCP_ENTITIES").ok()?;
    let names: Vec<String> = list
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    match falak_ai::mcp::McpConfig::new(ir, &names) {
        Ok(mut c) if !c.entities.is_empty() => {
            // Writes run as the signed-in user, through the policy engine (FALAK_MCP_WRITES=on).
            c.writes = std::env::var("FALAK_MCP_WRITES").as_deref() == Ok("on");
            Some(c)
        }
        Ok(_) => None,
        Err(e) => {
            eprintln!("mcp: not served: {e}");
            None
        }
    }
}

fn build_router(stack: &Stack, ir: &Ir) -> Router {
    let ir_arc = Arc::new(ir.clone());
    let ir_mcp = ir_arc.clone();
    let openapi = falak_core::openapi::generate(ir).to_string();

    let federated = stack.office.is_some();
    let router = match &stack.driver_stack {
        DriverStack::Sqlite { driver, identity } => {
            let data = if ir.app.tenancy == falak_contracts::ir::Tenancy::Database {
                let tenants = SqliteTenants::new(stack.tenant_dir.clone(), ir_arc.clone());
                Arc::new(TenantRouter::new(driver.clone(), Arc::new(tenants)))
                    as Arc<dyn NativeDriver>
            } else {
                driver.clone() as Arc<dyn NativeDriver>
            };
            create_router_with(
                ir_arc,
                Arc::new(data),
                stack.authenticator.clone(),
                options(),
            )
            .merge(local_auth(federated, identity.clone(), &stack.reset_sink))
        }
        DriverStack::Postgres { driver, identity } => create_router_with(
            ir_arc,
            driver.clone(),
            stack.authenticator.clone(),
            options(),
        )
        .merge(local_auth(federated, identity.clone(), &stack.reset_sink)),
    };
    // Enrolled: sign-in is Office's. Keys follow Office (an unknown `kid` fetches the
    // key set at once, so a rotation costs no request), and a tier 2 app that has lost
    // Office for too long only reads.
    let router = match &stack.office {
        Some(o) => router
            .layer(axum::middleware::from_fn_with_state(
                o.fed.clone(),
                falak_federation::read_only_gate,
            ))
            .layer(axum::middleware::from_fn_with_state(o.clone(), follow_keys)),
        None => router,
    };

    // MCP projection (T7.9): opt in with FALAK_MCP_ENTITIES=note,notebook. Off by default.
    let router = match mcp_config(ir) {
        Some(config) => {
            falak_ai::mcp::mcp_router(ir_mcp, config, stack.authenticator.clone(), router)
        }
        None => router,
    };

    #[cfg(feature = "flow")]
    let router = match &stack.flow {
        Some(fs) => {
            let api_state = falak_flow_runtime::FlowApiState::new(
                ir.app.name.clone(),
                fs.store.clone(),
                stack.authenticator.clone(),
            )
            .with_registry(fs.registry.clone())
            .with_connectors(fs.connectors.clone());
            router.merge(falak_flow_runtime::flow_router(api_state))
        }
        None => router,
    };

    router.route(
        "/openapi.json",
        get(move || {
            let body = openapi.clone();
            async move {
                let mut res = body.into_response();
                res.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                res
            }
        }),
    )
}

/// The address to listen on: this machine only, unless `FALAK_HOST` (or, failing that,
/// `HOST`) names another. `falak dev` never listens beyond this machine: it prints
/// password-reset tokens and lets a change drop data. An unreadable `FALAK_HOST` is an
/// error rather than a quiet fall back; an unreadable `HOST` (many shells set it to a
/// machine name) is ignored.
fn bind_address(
    falak_host: Option<&str>,
    host: Option<&str>,
    dev: bool,
) -> Result<std::net::IpAddr, String> {
    let loopback: std::net::IpAddr = [127, 0, 0, 1].into();
    let ip = match (falak_host, host) {
        (Some(h), _) => h
            .parse::<std::net::IpAddr>()
            .map_err(|_| format!("FALAK_HOST `{h}` is not an IP address"))?,
        (None, Some(h)) => h.parse().unwrap_or(loopback),
        (None, None) => loopback,
    };
    if dev && !ip.is_loopback() {
        return Err(format!(
            "`falak dev` listens on this machine only, not on {ip}. Use `falak serve` to listen elsewhere"
        ));
    }
    Ok(ip)
}

async fn serve(dir: PathBuf, port: u16, dev: bool) -> Result<u8, String> {
    // Build once. In `dev`, a broken app waits for a fix; in `serve` it is an error.
    let mut compiled = project::build(&dir)?;
    if compiled.is_none() && !dev {
        return Ok(1);
    }
    let mut fingerprint = watch::fingerprint(&dir);
    while compiled.is_none() {
        eprintln!("waiting for the errors above to be fixed...");
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let now = watch::fingerprint(&dir);
            if now != fingerprint {
                fingerprint = now;
                break;
            }
        }
        compiled = project::build(&dir)?;
    }
    let first = compiled.ok_or("internal: no compiled app")?;

    let has_flows = crate::flow::has_flow_sources(&dir)?;
    #[cfg(not(feature = "flow"))]
    if has_flows {
        return Err(
            "this app defines workflows in `flows/`; rebuild with `cargo build -p falak-cli --features flow`"
                .into(),
        );
    }

    #[cfg_attr(not(feature = "flow"), allow(unused_mut))]
    let mut stack = open_stack(&dir, &first.ir, dev).await?;
    prepare_tables(&stack, &first.ir, dev).await?;

    #[cfg(feature = "flow")]
    let (_flow_shutdown_tx, flow_shutdown_rx) = tokio::sync::watch::channel(false);
    #[cfg(feature = "flow")]
    if has_flows {
        let (plans, _, flow_diags) = crate::flow::compile_dir(&dir, &first.ir)?;
        let (fe, _) = project::print_diagnostics(&flow_diags);
        if fe > 0 {
            return Err(format!("cannot serve: {fe} flow validation error(s)"));
        }
        let store: Arc<dyn falak_flow_runtime::FlowStore> = match &stack.driver_stack {
            DriverStack::Sqlite { driver, .. } => {
                Arc::new(falak_flow_runtime::SqliteFlowStore::new((**driver).clone()))
            }
            #[cfg(feature = "flow-postgres")]
            DriverStack::Postgres { driver, .. } => Arc::new(
                falak_flow_runtime::PostgresFlowStore::new((**driver).clone()),
            ),
            #[cfg(not(feature = "flow-postgres"))]
            DriverStack::Postgres { .. } => {
                return Err("PostgreSQL Flow store requires `--features flow-postgres`".into());
            }
        };
        store
            .migrate()
            .await
            .map_err(|e| format!("cannot migrate Flow tables: {e}"))?;

        let core_driver: Arc<dyn NativeDriver> = match &stack.driver_stack {
            DriverStack::Sqlite { driver, .. } => driver.clone(),
            DriverStack::Postgres { driver, .. } => driver.clone(),
        };
        let mut reg = falak_flow_runtime::OperationRegistry::new();
        reg.register(Arc::new(falak_flow_runtime::CoreCommandOperation::new(
            Arc::new(first.ir.clone()),
            core_driver,
            store.clone(),
        )))
        .map_err(|e| format!("cannot register core.command: {e}"))?;

        // Load declarative model configuration (never hardcode app bindings or
        // silently substitute a fixture provider for a missing production provider).
        let models_path = std::env::var("FALAK_MODELS_CONFIG")
            .ok()
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| dir.join("models.yaml"));
        let mut gateway_builder = falak_models::ModelGateway::multi_provider();
        if models_path.is_file() {
            let cfg = falak_models::ModelsConfig::load_file(&models_path)
                .map_err(|e| format!("invalid models config `{}`: {e}", models_path.display()))?;
            for (name, pcfg) in &cfg.providers {
                let provider: Arc<dyn falak_models::ModelProvider> = match pcfg.kind {
                    falak_models::ProviderKind::Fixture => {
                        Arc::new(falak_models::FixtureProvider::new())
                    }
                    falak_models::ProviderKind::OpenaiCompatible
                    | falak_models::ProviderKind::LocalHttp => {
                        let api_key = pcfg
                            .api_key_env
                            .as_deref()
                            .and_then(|var| std::env::var(var).ok());
                        let mut http =
                            falak_models::HttpModelProvider::new(&pcfg.allow_hosts, api_key)?;
                        if pcfg.allow_private_endpoint
                            && let Some(ep) = &pcfg.endpoint
                        {
                            http =
                                http.with_private_transport(falak_models::PrivateTransportPolicy {
                                    allowed_urls: vec![ep.clone()],
                                });
                        }
                        Arc::new(http)
                    }
                };
                gateway_builder = gateway_builder.with_provider(name.clone(), provider);
            }
            for binding in cfg.bindings.into_values() {
                gateway_builder = gateway_builder.with_binding(binding);
            }
            let app_cap = cfg.budgets.app_cap_microcents.unwrap_or(10_000_000_000);
            gateway_builder = gateway_builder
                .with_budget_policy(cfg.budgets)
                .with_budget_ledger(Arc::new(falak_flow_runtime::StoreBudgetLedger::new(
                    first.ir.app.name.clone(),
                    app_cap,
                    store.clone(),
                )));
        }
        gateway_builder = gateway_builder.with_call_sink(Arc::new(
            falak_flow_runtime::StoreModelCallSink::new(store.clone()),
        ));
        let gateway = Arc::new(gateway_builder);
        falak_flow_runtime::register_ai_operations(&mut reg, gateway)
            .map_err(|e| format!("cannot register AI operations: {e}"))?;
        let artifacts_dir = crate::project::out_dir(&dir).join("artifacts");
        let artifact_store: Arc<dyn falak_models::ArtifactBlobStore> =
            Arc::new(falak_models::LocalArtifactStore::new(artifacts_dir));
        let doc_pipeline = Arc::new(falak_models::DocumentPipeline::new());
        reg.register(Arc::new(falak_flow_runtime::DocumentExtractOperation::new(
            doc_pipeline,
            artifact_store.clone(),
            store.clone(),
        )))
        .map_err(|e| format!("cannot register documents.extract: {e}"))?;

        // Load declarative connectors.yaml if present and register foundational connectors.
        let connectors_path = std::env::var("FALAK_CONNECTORS_CONFIG")
            .ok()
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| dir.join("connectors.yaml"));
        let connectors_cfg = if connectors_path.is_file() {
            Arc::new(
                falak_flow_runtime::ConnectorsConfig::load_file(&connectors_path).map_err(|e| {
                    format!(
                        "invalid connectors config `{}`: {e}",
                        connectors_path.display()
                    )
                })?,
            )
        } else {
            Arc::new(falak_flow_runtime::ConnectorsConfig {
                connectors_version: 1,
                connectors: Default::default(),
            })
        };
        let conn_driver: Arc<dyn NativeDriver> = match &stack.driver_stack {
            DriverStack::Sqlite { driver, .. } => driver.clone(),
            DriverStack::Postgres { driver, .. } => driver.clone(),
        };
        falak_flow_runtime::register_connectors(
            &mut reg,
            falak_flow_runtime::ConnectorRuntime {
                config: connectors_cfg.clone(),
                limiter: falak_flow_runtime::RateLimiter::default(),
                ir: Arc::new(first.ir.clone()),
                driver: conn_driver,
                store: store.clone(),
                blobs: artifact_store,
            },
        )
        .map_err(|e| format!("cannot register connectors: {e}"))?;

        // Optional Falak Office Compute v2 delegation (local-only apps skip this cleanly).
        if let Some(o) = &stack.office {
            let bridge = falak_flow_runtime::OfficeComputeBridge::from_app_key_json(
                &o.config.office_url,
                &first.ir.app.name,
                &o.key.to_json(),
                store.clone(),
            )
            .map_err(|e| format!("cannot initialize Office Compute bridge: {e}"))?;
            reg.register(Arc::new(falak_flow_runtime::OfficeJobOperation::new(
                Arc::new(bridge),
            )))
            .map_err(|e| format!("cannot register office.compute: {e}"))?;
        }

        let reg_arc = Arc::new(RwLock::new(reg));
        {
            let mut guard = reg_arc.write().unwrap_or_else(|e| e.into_inner());
            guard
                .register(Arc::new(falak_flow_runtime::FlowMapOperation::new(
                    reg_arc.clone(),
                )))
                .map_err(|e| format!("cannot register flow.map: {e}"))?;
            guard
                .register(Arc::new(falak_flow_runtime::FlowSubflowOperation::new(
                    store.clone(),
                    reg_arc.clone(),
                )))
                .map_err(|e| format!("cannot register flow.subflow: {e}"))?;
        }

        let coordinator = falak_flow_runtime::FlowCoordinator::new(
            first.ir.app.name.clone(),
            store.clone(),
            reg_arc.clone(),
        );
        let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
        coordinator
            .reload_plans(&plans, now_ms)
            .await
            .map_err(|e| format!("cannot publish Flow plans: {e}"))?;
        tokio::spawn(coordinator.clone().run_loop(flow_shutdown_rx));
        stack.flow = Some(FlowHandle {
            store,
            coordinator,
            registry: reg_arc,
            connectors: connectors_cfg,
        });
        println!("  Flow:    /flow/v1/ ({} flow(s))", plans.len());
    }

    if let Some(o) = &stack.office {
        // Learn the key set before the first request, then keep following.
        let (fed, config) = (o.fed.clone(), o.config.clone());
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(text) = falak_federation::http::fetch_jwks(&config) {
                let _ = fed.load_jwks(&text, falak_federation::now());
            }
        })
        .await;
        tokio::spawn(sync_office(o.clone()));
        if first.ir.uses_events() {
            let driver: Arc<dyn NativeDriver> = match &stack.driver_stack {
                DriverStack::Sqlite { driver, .. } => driver.clone(),
                DriverStack::Postgres { driver, .. } => driver.clone(),
            };
            tokio::spawn(run_events(o.clone(), driver, Arc::new(first.ir.clone())));
        }
        println!(
            "  Office:  {} (tier {}); sign-in is Office's",
            o.config.office_url, o.config.tier
        );
    }

    let current: Arc<RwLock<Router>> = Arc::new(RwLock::new(build_router(&stack, &first.ir)));
    let app = {
        let current = current.clone();
        Router::new().fallback(move |req: Request| {
            let router = current
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            async move {
                match router.oneshot(req).await {
                    Ok(res) => res,
                    Err(never) => match never {},
                }
            }
        })
    };

    let host_ip = bind_address(
        std::env::var("FALAK_HOST").ok().as_deref(),
        std::env::var("HOST").ok().as_deref(),
        dev,
    )?;
    let addr = SocketAddr::new(host_ip, port);
    if !host_ip.is_loopback() {
        eprintln!(
            "warning: listening on {host_ip}, not only this machine. This server speaks plain HTTP: \
             put it behind a TLS-terminating proxy and do not expose it directly"
        );
    }
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("cannot listen on {addr}: {e} (use --port to pick another)"))?;
    println!(
        "serving {} {} on http://{addr}  (ir sha256:{})",
        first.ir.app.name, first.ir.app.version, first.ir.content_hash
    );
    println!("  API:     http://{addr}/v1/   OpenAPI: http://{addr}/openapi.json");
    if dev {
        println!("  watching {} for changes (Ctrl-C to stop)", dir.display());
    }

    if dev {
        let (dir, stack) = (dir.clone(), stack.clone());
        let (current, name, mut hash) = (current, first.ir.app.name.clone(), first.ir.content_hash);
        tokio::spawn(async move {
            let mut last = watch::fingerprint(&dir);
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let now = watch::fingerprint(&dir);
                if now == last {
                    continue;
                }
                last = now;
                let built = match project::build(&dir) {
                    Ok(Some(c)) => c,
                    Ok(None) => {
                        eprintln!("the app has errors; still serving the last good version");
                        continue;
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        continue;
                    }
                };
                if built.ir.app.name != name {
                    eprintln!("the app was renamed; restart `falak dev` to apply it");
                    continue;
                }
                if built.ir.content_hash == hash {
                    continue;
                }
                if let Err(e) = prepare_tables(&stack, &built.ir, dev).await {
                    eprintln!("error: {e}");
                    continue;
                }
                #[cfg(feature = "flow")]
                if let Some(fh) = &stack.flow {
                    match crate::flow::compile_dir(&dir, &built.ir) {
                        Ok((plans, _, diags)) => {
                            let (fe, _) = project::print_diagnostics(&diags);
                            if fe > 0 {
                                eprintln!("flow reload failed; keeping last good version");
                                continue;
                            }
                            let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
                            if let Err(e) = fh.coordinator.reload_plans(&plans, now_ms).await {
                                eprintln!("flow reload error: {e}");
                                continue;
                            }
                        }
                        Err(e) => {
                            eprintln!("flow reload error: {e}");
                            continue;
                        }
                    }
                }
                *current
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    build_router(&stack, &built.ir);
                hash = built.ir.content_hash.clone();
                println!("reloaded (ir sha256:{hash})");
            }
        });
    }

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
        println!("\nstopping");
    })
    .await
    .map_err(|e| format!("server error: {e}"))?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::bind_address;

    #[test]
    fn listens_on_this_machine_unless_told_otherwise() {
        assert!(bind_address(None, None, false).unwrap().is_loopback());
        assert!(
            bind_address(None, Some("my-laptop"), false)
                .unwrap()
                .is_loopback()
        );
        assert_eq!(
            bind_address(Some("0.0.0.0"), None, false)
                .unwrap()
                .to_string(),
            "0.0.0.0"
        );
        assert!(bind_address(Some("nonsense"), None, false).is_err());
    }

    #[test]
    fn dev_never_listens_beyond_this_machine() {
        assert!(bind_address(Some("0.0.0.0"), None, true).is_err());
        assert!(bind_address(None, Some("0.0.0.0"), true).is_err());
        assert!(bind_address(Some("::1"), None, true).is_ok());
    }
}
