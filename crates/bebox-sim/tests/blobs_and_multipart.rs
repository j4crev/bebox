use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use bebox_core::SystemDb;
use bebox_core::config::{FsSource, ProjectSource};
use bebox_runtime::branch::CreateBranchRequest;
use bebox_runtime::outbound::HyperOutbound;
use bebox_runtime::{BeboxEngine, BoxClock, SystemClock, SystemRng};
use bebox_sim::SimBox;
use bytes::Bytes;
use serde_json::{Value, json};

struct MemSource {
    files: BTreeMap<String, Vec<u8>>,
}

impl MemSource {
    fn new(entries: &[(&str, &str)]) -> Self {
        let mut files = BTreeMap::new();
        for (k, v) in entries {
            files.insert((*k).to_string(), v.as_bytes().to_vec());
        }
        Self { files }
    }
}

impl ProjectSource for MemSource {
    fn read_text(&self, path: &str) -> Option<String> {
        self.files
            .get(path)
            .and_then(|b| String::from_utf8(b.clone()).ok())
    }

    fn read_bytes(&self, path: &str) -> Option<Vec<u8>> {
        self.files.get(path).cloned()
    }

    fn exists(&self, path: &str) -> bool {
        self.files.contains_key(path)
    }

    fn list(&self, dir: &str) -> Result<Vec<String>, String> {
        let prefix = if dir.is_empty() || dir == "." {
            String::new()
        } else {
            format!("{}/", dir.trim_end_matches('/'))
        };
        Ok(self
            .files
            .keys()
            .filter_map(|k| k.strip_prefix(&prefix).map(ToString::to_string))
            .collect())
    }

    fn env(&self, _key: &str) -> Option<String> {
        None
    }
}

fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or_else(|e| {
        panic!(
            "expected JSON body, got `{}`: {e}",
            String::from_utf8_lossy(bytes)
        )
    })
}

type MultipartPart<'a> = (&'a str, Option<(&'a str, &'a str)>, &'a [u8]);

fn build_multipart_body(boundary: &str, parts: &[MultipartPart<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, file_meta, payload) in parts {
        out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        if let Some((filename, content_type)) = file_meta {
            out.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n"
                )
                .as_bytes(),
            );
        } else {
            out.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            );
        }
        out.extend_from_slice(payload);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    out
}

async fn send_req(
    engine: &Arc<BeboxEngine>,
    branch_id: Option<(&str, u64)>,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> bebox_runtime::HandledResponse {
    let mut b = http::Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let req = b.body(Bytes::from(body)).unwrap();
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    if let Some((bid, now_ms)) = branch_id {
        let br = engine.branches.get(bid, now_ms).expect("branch exists");
        engine.handle_request_on_branch(br, req, peer, false).await
    } else {
        engine.handle_request(req, peer).await
    }
}

#[tokio::test]
async fn blobs_crud_presign_multipart_and_cow_branch_isolation() {
    let src = MemSource::new(&[
        (
            "bebox.toml",
            r#"
[app]
name = "blobs-demo"

[branches]
enabled = true
max_overlay_mb = 1

[blobs.uploads]
dir = "data/uploads"
prefix = "v1"
max_object_bytes = 2048

[[route]]
method = "POST"
path = "/upload"
auth = "none"
handler = "handlers/blobs.ts#upload"

[[route]]
method = "POST"
path = "/form"
auth = "none"
handler = "handlers/blobs.ts#formUrlencoded"

[[route]]
method = "GET"
path = "/files/{key}"
auth = "none"
handler = "handlers/blobs.ts#download"

[[route]]
method = "GET"
path = "/files"
auth = "none"
handler = "handlers/blobs.ts#listFiles"

[[route]]
method = "DELETE"
path = "/files/{key}"
auth = "none"
handler = "handlers/blobs.ts#removeFile"

[[route]]
method = "GET"
path = "/presign/{key}"
auth = "none"
handler = "handlers/blobs.ts#presign"

[[route]]
method = "POST"
path = "/put-raw"
auth = "none"
handler = "handlers/blobs.ts#putRaw"
"#,
        ),
        (
            "handlers/blobs.ts",
            r#"
export function upload(req, ctx) {
  const form = req.formData();
  const title = form.fields.title || "";
  const file = form.getFile("avatar");
  if (!file) {
    return { status: 400, json: { error: "missing avatar file" } };
  }
  const key = file.filename;
  const saved = ctx.blobs.put("uploads", key, file.bytes, { contentType: file.contentType });
  const head = ctx.blobs.head("uploads", key);
  return {
    status: 201,
    json: {
      title,
      filename: file.filename,
      contentType: file.contentType,
      size: file.size,
      saved,
      head,
    },
  };
}

export function formUrlencoded(req) {
  const form = req.formData();
  return {
    status: 200,
    json: {
      name: form.get("name"),
      tags: form.getAll("tag"),
      fields: form.fields,
    },
  };
}

export function download(req, ctx) {
  const obj = ctx.blobs.get("uploads", req.params.key);
  if (!obj) {
    return { status: 404, json: { error: "not found" } };
  }
  return {
    status: 200,
    headers: { "content-type": obj.contentType },
    bytes: obj.bytes,
  };
}

export function listFiles(req, ctx) {
  const prefix = req.query.prefix || "";
  return {
    status: 200,
    json: { keys: ctx.blobs.list("uploads", prefix) },
  };
}

export function removeFile(req, ctx) {
  const deleted = ctx.blobs.delete("uploads", req.params.key);
  return { status: 200, json: { deleted } };
}

export function presign(req, ctx) {
  return {
    status: 200,
    json: {
      get: ctx.blobs.presignGet("uploads", req.params.key, 120),
      put: ctx.blobs.presignPut("uploads", req.params.key, 60),
    },
  };
}

export function putRaw(req, ctx) {
  const bucket = req.body.bucket || "uploads";
  const key = req.body.key;
  const size = req.body.size || 4;
  const data = new Uint8Array(size);
  for (let i = 0; i < size; i++) data[i] = i & 0xff;
  return { status: 200, json: ctx.blobs.put(bucket, key, data) };
}
"#,
        ),
    ]);

    let sim = SimBox::start(&src, "bebox.toml", 42).unwrap();
    let now_ms = sim.clock.now_ms();

    // 1. Binary-safe multipart/form-data upload containing NUL and high bytes (PNG header + arbitrary bytes).
    let png_bytes: Vec<u8> = vec![
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0xFF, 0xFE, 0x01,
    ];
    let boundary = "----beboxBoundary7MA4YWxkTrZu0gW";
    let body = build_multipart_body(
        boundary,
        &[
            ("title", None, b"Hero Avatar"),
            ("avatar", Some(("hero.png", "image/png")), &png_bytes),
        ],
    );
    let ct = format!("multipart/form-data; boundary={boundary}");
    let up = send_req(
        &sim.engine,
        None,
        "POST",
        "/upload",
        &[("content-type", &ct)],
        body,
    )
    .await;
    assert_eq!(
        up.status.as_u16(),
        201,
        "upload failed: {}",
        String::from_utf8_lossy(&up.body)
    );
    let up_json = parse_json(&up.body);
    assert_eq!(up_json["title"], "Hero Avatar");
    assert_eq!(up_json["filename"], "hero.png");
    assert_eq!(up_json["size"], png_bytes.len());
    assert_eq!(up_json["head"]["exists"], true);
    assert_eq!(up_json["head"]["size"], png_bytes.len());

    // 2. Download returns exact unmodified binary bytes.
    let dl = send_req(&sim.engine, None, "GET", "/files/hero.png", &[], Vec::new()).await;
    assert_eq!(dl.status.as_u16(), 200);
    assert_eq!(dl.body.as_ref(), png_bytes.as_slice());

    // 3. application/x-www-form-urlencoded via req.formData().
    let form_resp = send_req(
        &sim.engine,
        None,
        "POST",
        "/form",
        &[("content-type", "application/x-www-form-urlencoded")],
        b"name=Alice+Smith&tag=rust&tag=wasm".to_vec(),
    )
    .await;
    assert_eq!(form_resp.status.as_u16(), 200);
    let fj = parse_json(&form_resp.body);
    assert_eq!(fj["name"], "Alice Smith");
    assert_eq!(fj["tags"], json!(["rust", "wasm"]));

    // 4. Presigned URLs work deterministically in simulation.
    let ps = send_req(
        &sim.engine,
        None,
        "GET",
        "/presign/hero.png",
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(ps.status.as_u16(), 200);
    let ps_json = parse_json(&ps.body);
    assert_eq!(ps_json["get"]["method"], "GET");
    assert_eq!(ps_json["put"]["method"], "PUT");
    assert!(
        ps_json["get"]["url"]
            .as_str()
            .unwrap()
            .contains("v1/hero.png")
    );
    assert!(
        ps_json["get"]["url"]
            .as_str()
            .unwrap()
            .contains("X-Amz-Expires=120")
    );

    // 5. Security guards: traversal key, undeclared bucket, and max_object_bytes fail closed.
    let json_hdr = [("content-type", "application/json")];
    let bad_key = send_req(
        &sim.engine,
        None,
        "POST",
        "/put-raw",
        &json_hdr,
        serde_json::to_vec(&json!({ "key": "../escape.txt", "size": 4 })).unwrap(),
    )
    .await;
    assert_eq!(bad_key.status.as_u16(), 500);

    let bad_bucket = send_req(
        &sim.engine,
        None,
        "POST",
        "/put-raw",
        &json_hdr,
        serde_json::to_vec(&json!({ "bucket": "nope", "key": "a.bin", "size": 4 })).unwrap(),
    )
    .await;
    assert_eq!(bad_bucket.status.as_u16(), 500);

    let too_big = send_req(
        &sim.engine,
        None,
        "POST",
        "/put-raw",
        &json_hdr,
        serde_json::to_vec(&json!({ "key": "huge.bin", "size": 3000 })).unwrap(),
    )
    .await;
    assert_eq!(too_big.status.as_u16(), 500);

    // 6. CoW Branch isolation: branch writes/deletes never touch prod, nested forks inherit overlay.
    let branch_a = sim
        .engine
        .create_branches(CreateBranchRequest::default())
        .unwrap()
        .pop()
        .unwrap();

    let b_put = send_req(
        &sim.engine,
        Some((&branch_a.id, now_ms)),
        "POST",
        "/put-raw",
        &json_hdr,
        serde_json::to_vec(&json!({ "key": "draft.bin", "size": 16 })).unwrap(),
    )
    .await;
    assert_eq!(b_put.status.as_u16(), 200);

    let b_del = send_req(
        &sim.engine,
        Some((&branch_a.id, now_ms)),
        "DELETE",
        "/files/hero.png",
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(b_del.status.as_u16(), 200);

    // Inside branch_a: hero.png is tombstoned, draft.bin exists.
    let b_list = send_req(
        &sim.engine,
        Some((&branch_a.id, now_ms)),
        "GET",
        "/files",
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(parse_json(&b_list.body)["keys"], json!(["draft.bin"]));
    let b_hero = send_req(
        &sim.engine,
        Some((&branch_a.id, now_ms)),
        "GET",
        "/files/hero.png",
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(b_hero.status.as_u16(), 404);

    // Nested fork inherits branch_a's blob overlay (draft.bin present, hero.png tombstoned).
    let branch_child = sim
        .engine
        .create_branches(CreateBranchRequest {
            from_branch: Some(branch_a.id.clone()),
            from_branch_token: branch_a.token.clone(),
            ..Default::default()
        })
        .unwrap()
        .pop()
        .unwrap();
    let child_list = send_req(
        &sim.engine,
        Some((&branch_child.id, now_ms)),
        "GET",
        "/files",
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(parse_json(&child_list.body)["keys"], json!(["draft.bin"]));

    // Production is 100% untouched: hero.png still exists, draft.bin does NOT exist!
    let prod_list = send_req(&sim.engine, None, "GET", "/files", &[], Vec::new()).await;
    assert_eq!(parse_json(&prod_list.body)["keys"], json!(["hero.png"]));
    let prod_hero = send_req(&sim.engine, None, "GET", "/files/hero.png", &[], Vec::new()).await;
    assert_eq!(prod_hero.status.as_u16(), 200);
    assert_eq!(prod_hero.body.as_ref(), png_bytes.as_slice());
}

#[tokio::test]
async fn local_fs_blob_bucket_persists_to_disk_and_supports_public_url() {
    let dir = std::env::temp_dir().join(format!(
        "bebox-blobs-fs-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("handlers")).unwrap();
    std::fs::write(
        dir.join("bebox.toml"),
        r#"
[app]
name = "fs-blobs"

[blobs.media]
dir = "uploads"
public_url = "https://cdn.example.com/media"

[[route]]
method = "POST"
path = "/put"
auth = "none"
handler = "handlers/fs.ts#put"

[[route]]
method = "GET"
path = "/url"
auth = "none"
handler = "handlers/fs.ts#url"
"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("handlers/fs.ts"),
        r#"
export function put(req, ctx) {
  ctx.blobs.put("media", "notes/hello.txt", "hello disk!");
  const got = ctx.blobs.get("media", "notes/hello.txt");
  return { status: 200, json: { text: got ? got.text() : null } };
}
export function url(_req, ctx) {
  return { status: 200, json: ctx.blobs.presignGet("media", "notes/hello.txt", 300) };
}
"#,
    )
    .unwrap();

    let src = FsSource::new(&dir);
    let sys_db = SystemDb::open(&dir.join("sys")).unwrap();
    let engine = BeboxEngine::from_parts(
        &src,
        "bebox.toml",
        None,
        sys_db,
        Arc::new(SystemClock::new()),
        Arc::new(SystemRng::new()),
        Arc::new(HyperOutbound::new(tokio::runtime::Handle::current())),
        true,
    )
    .unwrap();

    let resp = send_req(&engine, None, "POST", "/put", &[], Vec::new()).await;
    assert_eq!(resp.status.as_u16(), 200);
    assert_eq!(parse_json(&resp.body)["text"], "hello disk!");

    let on_disk = std::fs::read_to_string(dir.join("uploads/notes/hello.txt")).unwrap();
    assert_eq!(on_disk, "hello disk!");

    let url_resp = send_req(&engine, None, "GET", "/url", &[], Vec::new()).await;
    let presigned = parse_json(&url_resp.body)["url"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        presigned.starts_with("https://cdn.example.com/media/notes/hello.txt?method=GET&expires="),
        "unexpected local fs presign url: {presigned}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
