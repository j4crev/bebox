//! `bebox init` — Zero-config project scaffolder with embedded TypeScript SDK types
//! and a runnable `bebox test` deterministic simulation test suite.

use std::path::{Path, PathBuf};

const SDK_INDEX_DTS: &str = include_str!("../../../sdk/js/index.d.ts");
const SDK_TEST_DTS: &str = include_str!("../../../sdk/js/test.d.ts");

/// Template variant for `bebox init`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitTemplate {
    Minimal,
    Fullstack,
}

impl InitTemplate {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "minimal" | "min" => Ok(Self::Minimal),
            "fullstack" | "full" | "default" => Ok(Self::Fullstack),
            other => Err(format!(
                "unknown template `{other}` (expected `fullstack` or `minimal`)"
            )),
        }
    }
}

/// Summary of files created by [`init_project`].
#[derive(Debug, Clone)]
pub struct InitReport {
    pub target_dir: PathBuf,
    pub app_name: String,
    pub template: InitTemplate,
    pub files_written: Vec<String>,
}

/// Scaffolds a new `bebox` project at `target_dir`.
pub fn init_project(
    target_dir: &Path,
    name_override: Option<&str>,
    template: InitTemplate,
    force: bool,
) -> Result<InitReport, String> {
    if !force && target_dir.join("bebox.toml").exists() {
        return Err(format!(
            "`{}` already exists (pass `--force` to overwrite)",
            target_dir.join("bebox.toml").display()
        ));
    }

    let raw_name = name_override
        .map(str::to_string)
        .or_else(|| {
            target_dir
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty() && *s != ".")
                .map(str::to_string)
        })
        .or_else(|| {
            std::env::current_dir()
                .ok()
                .and_then(|p| p.file_name().and_then(|s| s.to_str()).map(str::to_string))
        })
        .unwrap_or_else(|| "bebox-app".to_string());
    let app_name = sanitize_app_name(&raw_name);

    std::fs::create_dir_all(target_dir.join("handlers"))
        .map_err(|e| format!("failed to create handlers/: {e}"))?;
    std::fs::create_dir_all(target_dir.join("tests"))
        .map_err(|e| format!("failed to create tests/: {e}"))?;
    std::fs::create_dir_all(target_dir.join(".bebox/sdk"))
        .map_err(|e| format!("failed to create .bebox/sdk/: {e}"))?;

    let mut files: Vec<(&str, String)> = vec![
        (".bebox/sdk/index.d.ts", SDK_INDEX_DTS.to_string()),
        (".bebox/sdk/test.d.ts", SDK_TEST_DTS.to_string()),
        ("tsconfig.json", render_tsconfig()),
        (".gitignore", render_gitignore()),
    ];

    match template {
        InitTemplate::Minimal => {
            files.push(("bebox.toml", render_minimal_toml(&app_name)));
            files.push(("handlers/api.ts", render_minimal_handler()));
            files.push(("tests/api.test.ts", render_minimal_test()));
        }
        InitTemplate::Fullstack => {
            files.push(("bebox.toml", render_fullstack_toml(&app_name)));
            files.push(("schema.sql", render_fullstack_schema()));
            files.push(("handlers/api.ts", render_fullstack_handler()));
            files.push(("tests/api.test.ts", render_fullstack_test()));
        }
    }

    let mut written = Vec::with_capacity(files.len());
    for (rel, content) in files {
        let full = target_dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create `{}`: {e}", parent.display()))?;
        }
        std::fs::write(&full, content)
            .map_err(|e| format!("failed to write `{}`: {e}", full.display()))?;
        written.push(rel.to_string());
    }

    Ok(InitReport {
        target_dir: target_dir.to_path_buf(),
        app_name,
        template,
        files_written: written,
    })
}

fn sanitize_app_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "bebox-app".to_string()
    } else {
        trimmed.to_string()
    }
}

fn render_tsconfig() -> String {
    r#"{
  "compilerOptions": {
    "target": "ES2022",
    "module": "ESNext",
    "moduleResolution": "bundler",
    "strict": true,
    "noEmit": true,
    "baseUrl": ".",
    "paths": {
      "@bebox/sdk": ["./.bebox/sdk/index.d.ts"],
      "@bebox/test": ["./.bebox/sdk/test.d.ts"]
    }
  },
  "include": ["handlers/**/*.ts", "tests/**/*.ts", ".bebox/sdk/**/*.d.ts"]
}
"#
    .to_string()
}

fn render_gitignore() -> String {
    r#"data/
dist/
.env
.bebox/target/
.bebox/native-build/
.bebox/branches/
"#
    .to_string()
}

fn render_minimal_toml(app_name: &str) -> String {
    format!(
        r#"[app]
name = "{app_name}"
version = 1

[server]
listen = "127.0.0.1:8080"

[[route]]
path = "/hello"
method = "GET"
handler = "handlers/api.ts#hello"
"#
    )
}

fn render_minimal_handler() -> String {
    r#"import type { BeboxContext, HandlerRequest, HandlerResponse } from "@bebox/sdk";

export async function hello(
  req: HandlerRequest,
  ctx: BeboxContext,
): Promise<HandlerResponse> {
  const name = String(req.query.name ?? "world");
  return {
    status: 200,
    json: {
      message: `hello, ${name}`,
      at_ms: ctx.nowMs(),
    },
  };
}
"#
    .to_string()
}

fn render_minimal_test() -> String {
    r#"import { describe, test, expect, createSim } from "@bebox/test";

describe("hello endpoint", () => {
  test("returns greeting with query parameter", () => {
    const sim = createSim();
    const res = sim.get("/hello?name=bebox");
    expect(res.status).toBe(200);
    expect(res.json().message).toBe("hello, bebox");
  });
});
"#
    .to_string()
}

fn render_fullstack_toml(app_name: &str) -> String {
    format!(
        r#"[app]
name = "{app_name}"
version = 1

[server]
listen = "127.0.0.1:8080"

[sql]
dir = "data/sql"
schema = "schema.sql"

[[job]]
name = "audit_log"
handler = "handlers/api.ts#onAuditJob"
concurrency = 2

[[route]]
path = "/items"
method = "POST"
handler = "handlers/api.ts#createItem"

[[route]]
path = "/items/{{id}}"
method = "GET"
params = {{ id = {{ type = "integer", min = 1 }} }}
cache = {{ ttl = "60s" }}
handler = "handlers/api.ts#getItem"

[[route]]
path = "/audit"
method = "GET"
handler = "handlers/api.ts#listAudit"
"#
    )
}

fn render_fullstack_schema() -> String {
    r#"CREATE TABLE IF NOT EXISTS items (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY,
  item_id INTEGER NOT NULL,
  detail TEXT NOT NULL
);
"#
    .to_string()
}

fn render_fullstack_handler() -> String {
    r#"import type { BeboxContext, HandlerRequest, HandlerResponse } from "@bebox/sdk";

interface CreateItemBody {
  id: number;
  name: string;
}

export async function createItem(
  req: HandlerRequest<CreateItemBody>,
  ctx: BeboxContext,
): Promise<HandlerResponse> {
  const id = Number(req.body?.id);
  const name = String(req.body?.name ?? "").trim();
  if (!Number.isInteger(id) || id < 1 || !name) {
    return { status: 400, json: { error: "valid positive integer `id` and non-empty `name` required" } };
  }
  const now = ctx.nowMs();
  ctx.sql.exec(
    "INSERT INTO items (id, name, created_at_ms) VALUES (?, ?, ?)",
    [id, name, now],
  );
  ctx.jobs.enqueue("audit_log", { item_id: id, detail: `created:${name}` });
  return { status: 201, json: { id, name, created_at_ms: now } };
}

export function getItem(
  req: HandlerRequest<unknown, { id: number }>,
  ctx: BeboxContext,
): HandlerResponse {
  const id = Number(req.params.id);
  const res = ctx.sql.query("SELECT id, name, created_at_ms FROM items WHERE id = ?", [id]);
  if (!res.rows.length) {
    return { status: 404, json: { error: "item not found" } };
  }
  return { status: 200, json: res.rows[0] };
}

export function onAuditJob(
  req: HandlerRequest<{ item_id: number; detail: string }>,
  ctx: BeboxContext,
): HandlerResponse {
  const itemId = Number(req.body.item_id);
  const detail = String(req.body.detail);
  ctx.sql.tx((tx) => {
    const maxRes = tx.query("SELECT COALESCE(MAX(id), 0) AS max_id FROM audit_events", []);
    const nextId = Number((maxRes.rows[0] && maxRes.rows[0].max_id) || 0) + 1;
    tx.exec(
      "INSERT INTO audit_events (id, item_id, detail) VALUES (?, ?, ?)",
      [nextId, itemId, detail],
    );
  });
  return { status: 200, json: { recorded: true } };
}

export function listAudit(_req: HandlerRequest, ctx: BeboxContext): HandlerResponse {
  const res = ctx.sql.query("SELECT id, item_id, detail FROM audit_events ORDER BY id ASC", []);
  return { status: 200, json: { events: res.rows } };
}
"#
    .to_string()
}

fn render_fullstack_test() -> String {
    r#"import { describe, test, expect, createSim } from "@bebox/test";

describe("items API", () => {
  test("persists items across restart, serves cached reads, and runs background jobs", () => {
    const sim = createSim({ seed: 42 });

    // 1. Create an item and verify 201 response.
    const created = sim.post("/items", { json: { id: 1, name: "widget" } });
    expect(created.status).toBe(201);
    expect(created.json().name).toBe("widget");

    // 2. First GET misses cache; second GET hits ReadSetCache!
    const g1 = sim.get("/items/1");
    expect(g1.status).toBe(200);
    expect(g1.json().name).toBe("widget");
    const statsBefore = sim.cacheStats();
    const g2 = sim.get("/items/1");
    expect(g2.status).toBe(200);
    expect(sim.cacheStats().hits).toBeGreaterThan(statsBefore.hits);

    // 3. Drain background scheduler -> audit_log job runs deterministically.
    const report = sim.drainScheduler();
    expect(report.jobs_completed).toBe(1);

    // 4. Simulate a full process restart against the same disks -> SQL data survives!
    sim.restart();
    const afterRestart = sim.get("/items/1");
    expect(afterRestart.status).toBe(200);
    expect(afterRestart.json().name).toBe("widget");

    const audit = sim.get("/audit");
    expect(audit.status).toBe(200);
    expect(audit.json().events).toHaveLength(1);
    expect(audit.json().events[0].detail).toBe("created:widget");
  });
});
"#
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bebox_sim::{TestRunOptions, run_project_tests};

    #[test]
    fn init_fullstack_and_minimal_projects_pass_bebox_test_out_of_the_box() {
        for (label, tmpl) in [
            ("fullstack", InitTemplate::Fullstack),
            ("minimal", InitTemplate::Minimal),
        ] {
            let dir =
                std::env::temp_dir().join(format!("bebox-init-{label}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);

            let rep = init_project(&dir, Some(&format!("demo-{label}")), tmpl, false)
                .expect("init_project");
            assert!(dir.join("bebox.toml").is_file());
            assert!(dir.join(".bebox/sdk/index.d.ts").is_file());
            assert!(dir.join(".bebox/sdk/test.d.ts").is_file());
            assert!(dir.join("tsconfig.json").is_file());
            assert!(!rep.files_written.is_empty());

            // Second init without `--force` refuses to overwrite.
            assert!(init_project(&dir, None, tmpl, false).is_err());

            // The generated `tests/api.test.ts` MUST pass immediately with `bebox test`!
            let suite = run_project_tests(&dir, &[], &TestRunOptions::default())
                .expect("run_project_tests");
            assert!(
                suite.all_passed(),
                "generated {label} project tests failed: {:?}",
                suite.results
            );
            assert_eq!(suite.passed_count(), 1);

            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
