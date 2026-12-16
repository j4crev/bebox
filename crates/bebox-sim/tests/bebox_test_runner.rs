//! Integration tests for the user-facing `@bebox/test` simulation runner (`bebox test`).

use bebox_core::config::MemorySource;
use bebox_sim::{TestFileInput, TestRunOptions, run_test_files};

#[test]
fn bebox_test_runner_supports_async_time_travel_outbound_mocks_helpers_and_restart() {
    let source = MemorySource::default()
        .with_text(
            "bebox.toml",
            r#"[app]
name = "sim-test-demo"

[outbound.billing]
url = "https://billing.example.test"

[sql]
dir = "data/sql"
schema = "schema.sql"

[[job]]
name = "delayed_charge"
handler = "handlers/app.ts#chargeJob"

[[route]]
path = "/orders"
method = "POST"
handler = "handlers/app.ts#createOrder"

[[route]]
path = "/orders/{id}"
method = "GET"
params = { id = { type = "integer", min = 1 } }
handler = "handlers/app.ts#getOrder"
"#,
        )
        .with_text(
            "schema.sql",
            "CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, status TEXT NOT NULL, created_at_ms INTEGER NOT NULL);\n",
        )
        .with_text(
            "handlers/app.ts",
            r#"export async function createOrder(req: any, ctx: any) {
  const id = Number(req.body.id);
  ctx.sql.exec("INSERT INTO orders (id, status, created_at_ms) VALUES (?, ?, ?)", [id, "pending", ctx.nowMs()]);
  ctx.jobs.enqueue("delayed_charge", { id }, { delayMs: 60_000 });
  return { status: 201, json: { id, status: "pending" } };
}

export function chargeJob(req: any, ctx: any) {
  const id = Number(req.body.id);
  const res = ctx.fetch("billing", "POST", "/charge", { body: { id } });
  const nextStatus = res.status === 200 ? "paid" : "failed";
  ctx.sql.exec("UPDATE orders SET status = ? WHERE id = ?", [nextStatus, id]);
  return { status: 200, json: { status: nextStatus } };
}

export function getOrder(req: any, ctx: any) {
  const id = Number(req.params.id);
  const rows = ctx.sql.query("SELECT id, status, created_at_ms FROM orders WHERE id = ?", [id]).rows;
  if (!rows.length) return { status: 404, json: { error: "not found" } };
  return { status: 200, json: rows[0] };
}
"#,
        )
        .with_text(
            "tests/helpers.ts",
            "export const ORDER_ID = 42;\n",
        );

    let test_file = TestFileInput {
        path: "tests/orders.test.ts".to_string(),
        source: r#"import { describe, test, expect, createSim } from "@bebox/test";
import { ORDER_ID } from "./helpers";

describe("orders lifecycle", () => {
  test("delayed job fires after virtual time advance and survives restart", async () => {
    const sim = createSim({ seed: 7 });
    sim.mockOutbound({
      service: "billing",
      method: "POST",
      path: "/charge",
      status: 200,
      body: { charged: true },
    });

    const created = sim.post("/orders", { json: { id: ORDER_ID } });
    expect(created.status).toBe(201);
    expect(created.json()).toEqual({ id: ORDER_ID, status: "pending" });

    // Before 60s delay elapses, job has not run yet.
    const early = sim.drainScheduler();
    expect(early.jobs_completed).toBe(0);

    // Advance virtual clock by 61s and drain scheduler!
    const afterDelay = sim.advanceAndDrain("61s");
    expect(afterDelay.jobs_completed).toBe(1);
    expect(sim.outboundCalls()).toHaveLength(1);
    expect(sim.outboundCalls()[0].service).toBe("billing");

    // Full crash/restart durability check.
    sim.restart();
    const fetched = await Promise.resolve(sim.get(`/orders/${ORDER_ID}`));
    expect(fetched.status).toBe(200);
    expect(fetched.json().status).toBe("paid");
    expect(fetched.json().status).not.toBe("pending");
  });

  test("intentional failure reports clear assertion message", () => {
    expect(1 + 1).toBe(3);
  });
});
"#
        .to_string(),
    };

    // Full run: 1 pass + 1 intentional fail.
    let report = run_test_files(
        &source,
        std::slice::from_ref(&test_file),
        &TestRunOptions::default(),
    )
    .expect("run_test_files");
    assert_eq!(report.files_run, 1);
    assert_eq!(report.passed_count(), 1, "results={:?}", report.results);
    assert_eq!(report.failed_count(), 1, "results={:?}", report.results);
    let fail_case = report.results.iter().find(|r| !r.passed).unwrap();
    assert!(
        fail_case
            .error
            .as_deref()
            .unwrap_or("")
            .contains("expected 2 to be 3"),
        "unexpected error: {:?}",
        fail_case.error
    );

    // Filtered run: only passing test executes.
    let filtered = run_test_files(
        &source,
        &[test_file],
        &TestRunOptions {
            seed: 7,
            filter: Some("virtual time".into()),
            config_file: "bebox.toml".into(),
        },
    )
    .expect("filtered run");
    assert_eq!(filtered.results.len(), 1);
    assert!(filtered.all_passed());
}
