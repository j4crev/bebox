use super::*;

#[test]
fn env_default_syntax_and_expanded_bebox_allowlist() {
    let cfg = r#"
[app]
name = "env-test"

[state]
dir = "{env.STATE_DIR:-data/custom-state}"
preset = "ledger"

[sql]
dir = "{env.SQL_DIR:-data/custom-sql}"

[admin]
token = "{env.ADMIN_TOK:-dev-admin-secret}"
listen = "{env.ADMIN_LISTEN:-127.0.0.1:9099}"

[cluster]
node_id = 1
listen = "{env.CLUSTER_LISTEN:-127.0.0.1:9101}"
state_listen = "{env.CLUSTER_STATE_LISTEN:-127.0.0.1:10101}"
auth_token = "{env.CLUSTER_TOK:-dev-cluster-tok}"

[[cluster.peers]]
id = 1
addr = "{env.PEER1_ADDR:-127.0.0.1:9101}"
state_addr = "{env.PEER1_STATE_ADDR:-127.0.0.1:10101}"
url = "{env.PEER1_URL:-http://127.0.0.1:8080}"

[backup]
enabled = true
endpoint = "{env.S3_ENDPOINT:-https://r2.example.com}"
bucket = "{env.S3_BUCKET:-dev-bucket}"
region = "{env.S3_REGION:-auto}"
prefix = "{env.S3_PREFIX:-staging/app}"
access_key_id = "{env.S3_KEY:-ak}"
secret_access_key = "{env.S3_SECRET:-sk}"

[workers.py]
command = ["python3", "worker.py"]
extensions = [".py"]
cwd = "{env.WORKER_CWD:-.}"
url = "{env.WORKER_URL:-http://127.0.0.1:4000}"
env = { MODEL = "{env.MODEL_NAME:-default-model}" }

[[route]]
path = "/ping"
method = "GET"
respond = { status = 200, text = "ok" }
"#;
    // Defaults apply when env vars are unset or empty.
    let src = MemorySource::default()
        .with_text("bebox.toml", cfg)
        .with_env("S3_BUCKET", "")
        .with_env("S3_REGION", "us-east-1");
    let compiled = compile_project(&src, "bebox.toml").expect("compile with defaults");
    assert_eq!(
        compiled.state_config.as_ref().unwrap().dir,
        "data/custom-state"
    );
    assert_eq!(compiled.sql_config.as_ref().unwrap().dir, "data/custom-sql");
    assert_eq!(compiled.admin.token.as_deref(), Some("dev-admin-secret"));
    assert_eq!(compiled.admin.listen.as_deref(), Some("127.0.0.1:9099"));
    let cl = compiled.cluster.as_ref().unwrap();
    assert_eq!(cl.listen, "127.0.0.1:9101");
    assert_eq!(cl.state_listen.as_deref(), Some("127.0.0.1:10101"));
    assert_eq!(cl.peers[0].addr, "127.0.0.1:9101");
    assert_eq!(cl.peers[0].state_addr.as_deref(), Some("127.0.0.1:10101"));
    assert_eq!(cl.peers[0].url, "http://127.0.0.1:8080");
    let bk = compiled.backup.as_ref().unwrap();
    assert_eq!(bk.bucket, "dev-bucket");
    assert_eq!(bk.region, "us-east-1");
    assert_eq!(bk.prefix.as_deref(), Some("staging/app"));
    let w = &compiled.workers["py"];
    assert_eq!(w.cwd.as_deref(), Some("."));
    assert_eq!(w.url.as_deref(), Some("http://127.0.0.1:4000"));
    assert_eq!(
        w.env.get("MODEL").map(String::as_str),
        Some("default-model")
    );

    // Symbolic compilation also succeeds with no env vars set.
    let sym = compile_project_symbolic(
        &MemorySource::default().with_text("bebox.toml", cfg),
        "bebox.toml",
    )
    .expect("symbolic compile");
    assert!(sym.backup.is_some());
}

#[test]
fn env_rejected_in_unsupported_bebox_native_fields() {
    let cases = [
        (
            "[app]\nname = \"{env.APP_NAME}\"\n[[route]]\npath = \"/\"\nmethod = \"GET\"\nrespond = { status = 200, text = \"ok\" }\n",
            "app.name",
        ),
        (
            "[workers.py]\ncommand = [\"{env.PY_BIN}\", \"w.py\"]\nextensions = [\".py\"]\n[[route]]\npath = \"/\"\nmethod = \"GET\"\nrespond = { status = 200, text = \"ok\" }\n",
            "workers.py.command[0]",
        ),
        (
            "[backup]\nendpoint = \"file:///tmp/b\"\nwal_interval = \"{env.WAL_INT}\"\n[[route]]\npath = \"/\"\nmethod = \"GET\"\nrespond = { status = 200, text = \"ok\" }\n",
            "backup.wal_interval",
        ),
    ];
    for (toml_str, expected_path) in cases {
        let src = MemorySource::default().with_text("bebox.toml", toml_str);
        let err = compile_project(&src, "bebox.toml")
            .err()
            .expect("must fail");
        assert!(
            err.contains(expected_path) && err.contains("does not support `{env.*}`"),
            "unexpected error for {expected_path}: {err}"
        );
    }
}

#[test]
fn parses_and_validates_dotenv() {
    let parsed = parse_dotenv(
        r#"
# comment
FOO=bar
export BAZ="line1\nline2" # trailing
SINGLE='raw \n value'
URL=https://example.com#hash
INLINE=abc # comment
"#,
    )
    .unwrap();
    assert_eq!(parsed.get("FOO").map(String::as_str), Some("bar"));
    assert_eq!(parsed.get("BAZ").map(String::as_str), Some("line1\nline2"));
    assert_eq!(
        parsed.get("SINGLE").map(String::as_str),
        Some(r"raw \n value")
    );
    assert_eq!(
        parsed.get("URL").map(String::as_str),
        Some("https://example.com#hash")
    );
    assert_eq!(parsed.get("INLINE").map(String::as_str), Some("abc"));

    assert!(parse_dotenv("BADLINE").is_err());
    assert!(parse_dotenv("9BAD=1").is_err());
    assert!(parse_dotenv("UNCLOSED=\"abc").is_err());
}
