//! Tier 0 zero-allocation `dimedb` Rust code generator for `boxc`.
//!
//! Compiles a declarative `DynamicSchema` (e.g. `preset = "ledger"`, `preset = "holds"`,
//! or custom `[[state.tables]]` + `[[state.commands]]`) straight into strongly typed native
//! Rust `#[derive(Tables)]` + `Program` + `Engine<Tier0Program>` code with zero Wasm
//! boundary or `DynamicProgram` `OrderedKey` overhead, plus a `bebox_runtime::FusedStateBackend`
//! adapter so `BeboxEngine` executes directly against native `Tier0State` B-trees.

#[cfg(any(feature = "state", feature = "sql"))]
use std::collections::BTreeSet;
#[cfg(any(feature = "state", feature = "sql"))]
use std::fmt::Write as _;

#[cfg(feature = "state")]
mod state_tier0 {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;

    use dimedb_wasm::dynamic::DynamicSchema;

    use super::{pascal_case, sanitize_ident};

    fn resolve_tier0_error_reply(schema: &DynamicSchema) -> Option<String> {
        for preferred in ["Invalid", "Error", "Rejected"] {
            if let Some(r) = schema
                .replies
                .iter()
                .find(|r| r.name.eq_ignore_ascii_case(preferred) && r.fields.is_empty())
            {
                return Some(format!("Tier0Reply::{}", pascal_case(&r.name)));
            }
        }
        schema
            .replies
            .iter()
            .find(|r| r.fields.is_empty())
            .map(|r| format!("Tier0Reply::{}", pascal_case(&r.name)))
    }

    /// Returns `true` if every table/command in `schema` can be compiled cleanly to
    /// zero-allocation native Rust Tier 0 `dimedb` structs.
    pub fn can_fuse_tier0(schema: &DynamicSchema) -> bool {
        if schema.tables.is_empty() || !schema.has_all_declarative_rules() {
            return false;
        }
        let Some(err_reply) = resolve_tier0_error_reply(schema) else {
            return false;
        };
        for t in &schema.tables {
            if rust_type(&t.key).is_none() {
                return false;
            }
            if t.fields.iter().any(|f| rust_type(&f.ty).is_none()) {
                return false;
            }
        }
        for c in &schema.commands {
            if c.fields.iter().any(|f| rust_type(&f.ty).is_none()) {
                return false;
            }
            if let Some(rule) = &c.rule {
                if rule.load.values().any(|l| l.count.is_some()) {
                    return false;
                }
                let cmd_fields: BTreeSet<String> =
                    c.fields.iter().map(|f| sanitize_ident(&f.name)).collect();
                let mut optional_vars = BTreeSet::new();
                for (vname, l) in &rule.load {
                    if let Some(ref k) = l.key
                        && try_translate_expr(k, &optional_vars, &cmd_fields, &err_reply).is_none()
                    {
                        return false;
                    }
                    if l.or_reject.is_none() {
                        optional_vars.insert(sanitize_ident(vname));
                    }
                }
                for req in &rule.require {
                    if try_translate_expr(&req.check, &optional_vars, &cmd_fields, &err_reply)
                        .is_none()
                    {
                        return false;
                    }
                    for v in req.with.values() {
                        if try_translate_expr(v, &optional_vars, &cmd_fields, &err_reply).is_none()
                        {
                            return false;
                        }
                    }
                }
                for put in &rule.put {
                    if try_translate_expr(&put.key, &optional_vars, &cmd_fields, &err_reply)
                        .is_none()
                    {
                        return false;
                    }
                    for v in put.set.values() {
                        if try_translate_expr(v, &optional_vars, &cmd_fields, &err_reply).is_none()
                        {
                            return false;
                        }
                    }
                }
                for del in &rule.delete {
                    if try_translate_expr(&del.key, &optional_vars, &cmd_fields, &err_reply)
                        .is_none()
                    {
                        return false;
                    }
                }
                for v in rule.reply.fields.values() {
                    if try_translate_expr(v, &optional_vars, &cmd_fields, &err_reply).is_none() {
                        return false;
                    }
                }
            }
        }
        for r in &schema.replies {
            if r.fields.iter().any(|f| rust_type(&f.ty).is_none()) {
                return false;
            }
        }
        true
    }

    /// Generates a complete `#![forbid(unsafe_code)]` Rust source module (`tier0_state.rs`)
    /// implementing `Tier0State`, `Tier0Command`, `Tier0Reply`, `Tier0Program`,
    /// `Tier0Engine`, and `Tier0FusedState` (`impl bebox_runtime::FusedStateBackend`) directly
    /// over `dimedb::Engine<Tier0Program>`.
    pub fn generate_tier0_state_module(schema: &DynamicSchema) -> Result<String, String> {
        if !can_fuse_tier0(schema) {
            return Err(
                "schema contains non-declarative or unsupported types for Tier 0 fusion".into(),
            );
        }

        let mut out = String::with_capacity(16384);
        writeln!(
            out,
            "//! Auto-generated Tier 0 zero-allocation `dimedb` engine synthesized by `boxc`.\n\
         #![forbid(unsafe_code)]\n\
         #![allow(dead_code, unused_variables, unused_parens, clippy::all)]\n\n\
         use std::path::Path;\n\
         use std::sync::Arc;\n\
         use bebox_core::ReadSetCache;\n\
         use bebox_runtime::{{FusedStateBackend, FusedStateBranch}};\n\
         use dimedb::disk::Dir;\n\
         use dimedb::program::{{Program, Verdict}};\n\
         use dimedb::table::{{Row, Table}};\n\
         use dimedb::{{Branch, Decode, Encode, Engine, Lookup, Options, Outcome, Tables}};\n\
         use dimedb_wasm::dynamic::{{DynamicChangeEvent, DynamicRowChange, DynamicSchema}};\n\
         use serde::{{Deserialize, Serialize}};\n\
         use serde_json::{{Value, json}};\n\
         use tokio::sync::broadcast;\n"
        )
        .unwrap();

        // 1. Row structs for each table.
        for t in &schema.tables {
            let row_name = row_struct_name(&t.name);
            writeln!(
                out,
                "#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode, Serialize, Deserialize)]\n\
             pub struct {row_name} {{"
            )
            .unwrap();
            for f in &t.fields {
                let rty = rust_type(&f.ty).unwrap();
                writeln!(out, "    pub {}: {rty},", sanitize_ident(&f.name)).unwrap();
            }
            writeln!(out, "}}\n").unwrap();

            writeln!(
                out,
                "impl {row_name} {{\n    pub fn to_json(&self) -> Value {{\n        json!({{"
            )
            .unwrap();
            for f in &t.fields {
                let fid = sanitize_ident(&f.name);
                let expr = to_json_expr(&format!("self.{fid}"), &f.ty);
                writeln!(out, "            {:?}: {expr},", f.name).unwrap();
            }
            writeln!(out, "        }})\n    }}\n}}\n").unwrap();
        }

        // 2. `#[derive(Tables)] pub struct Tier0State`
        writeln!(
            out,
            "#[derive(Debug, Clone, Default, PartialEq, Eq, Tables)]\n\
         #[dimedb(writes = Tier0Write)]\n\
         pub struct Tier0State {{"
        )
        .unwrap();
        for t in &schema.tables {
            let kty = rust_type(&t.key).unwrap();
            let row_name = row_struct_name(&t.name);
            writeln!(
                out,
                "    #[dimedb(table = {})]\n    pub {}: Table<{kty}, {row_name}>,",
                t.tag,
                sanitize_ident(&t.name)
            )
            .unwrap();
        }
        writeln!(out, "}}\n").unwrap();

        // 3. `Tier0Command` enum
        writeln!(
            out,
            "#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode, Serialize, Deserialize)]\n\
         pub enum Tier0Command {{"
        )
        .unwrap();
        for c in &schema.commands {
            let vname = pascal_case(&c.name);
            if c.fields.is_empty() {
                writeln!(out, "    #[dimedb(tag = {})]\n    {vname},", c.tag).unwrap();
            } else {
                writeln!(out, "    #[dimedb(tag = {})]\n    {vname} {{", c.tag).unwrap();
                for f in &c.fields {
                    let rty = rust_type(&f.ty).unwrap();
                    writeln!(out, "        {}: {rty},", sanitize_ident(&f.name)).unwrap();
                }
                writeln!(out, "    }},").unwrap();
            }
        }
        writeln!(out, "}}\n").unwrap();

        // 4. `Tier0Reply` enum + `to_json`
        writeln!(
            out,
            "#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode, Serialize, Deserialize)]\n\
         pub enum Tier0Reply {{"
        )
        .unwrap();
        for r in &schema.replies {
            let vname = pascal_case(&r.name);
            if r.fields.is_empty() {
                writeln!(out, "    #[dimedb(tag = {})]\n    {vname},", r.tag).unwrap();
            } else {
                writeln!(out, "    #[dimedb(tag = {})]\n    {vname} {{", r.tag).unwrap();
                for f in &r.fields {
                    let rty = rust_type(&f.ty).unwrap();
                    writeln!(out, "        {}: {rty},", sanitize_ident(&f.name)).unwrap();
                }
                writeln!(out, "    }},").unwrap();
            }
        }
        writeln!(out, "}}\n").unwrap();

        writeln!(
            out,
            "impl Tier0Reply {{\n    pub fn to_json(&self) -> Value {{\n        match self {{"
        )
        .unwrap();
        if schema.replies.is_empty() {
            writeln!(out, "            _ => json!({{}}),").unwrap();
        } else {
            for r in &schema.replies {
                let vname = pascal_case(&r.name);
                if r.fields.is_empty() {
                    writeln!(
                        out,
                        "            Tier0Reply::{vname} => json!({{ \"kind\": {:?} }}),",
                        r.name
                    )
                    .unwrap();
                } else {
                    let binds: Vec<String> =
                        r.fields.iter().map(|f| sanitize_ident(&f.name)).collect();
                    writeln!(
                    out,
                    "            Tier0Reply::{vname} {{ {} }} => json!({{\n                \"kind\": {:?},",
                    binds.join(", "),
                    r.name
                )
                .unwrap();
                    for f in &r.fields {
                        let fid = sanitize_ident(&f.name);
                        let expr = to_json_expr(&format!("(*{fid})"), &f.ty);
                        writeln!(out, "                {:?}: {expr},", f.name).unwrap();
                    }
                    writeln!(out, "            }}),").unwrap();
                }
            }
        }
        writeln!(out, "        }}\n    }}\n}}\n").unwrap();

        // 5. `impl Program for Tier0Program`
        writeln!(
        out,
        "pub struct Tier0Program;\n\n\
         impl Program for Tier0Program {{\n\
             type State = Tier0State;\n\
             type Command = Tier0Command;\n\
             type Reply = Tier0Reply;\n\
             const VERSION: u32 = {};\n\n\
             fn check(state: &Self::State, cmd: &Self::Command, now_ms: u64) -> Verdict<Tier0Write, Self::Reply> {{\n\
                 match cmd {{",
        schema.app.version
    )
    .unwrap();

        let err_reply = resolve_tier0_error_reply(schema)
            .ok_or_else(|| "Tier 0 fusion requires at least one unit error reply".to_string())?;
        for c in &schema.commands {
            let vname = pascal_case(&c.name);
            let rule = c.rule.as_ref().unwrap();
            if c.fields.is_empty() {
                writeln!(out, "            Tier0Command::{vname} => {{").unwrap();
            } else {
                let binds: Vec<String> = c.fields.iter().map(|f| sanitize_ident(&f.name)).collect();
                writeln!(
                    out,
                    "            Tier0Command::{vname} {{ {} }} => {{",
                    binds.join(", ")
                )
                .unwrap();
            }

            let mut cmd_ref_fields = BTreeSet::new();
            for f in &c.fields {
                cmd_ref_fields.insert(sanitize_ident(&f.name));
            }

            let mut optional_vars = BTreeSet::new();
            for (var_name, load) in &rule.load {
                let var_id = sanitize_ident(var_name);
                if let (Some(tbl), Some(key_expr)) = (&load.get, &load.key) {
                    let tbl_id = sanitize_ident(tbl);
                    let key_rust =
                        translate_expr(key_expr, &optional_vars, &cmd_ref_fields, &err_reply)?;
                    if let Some(rej) = &load.or_reject {
                        let rej_expr = format_reply_ctor(
                            schema,
                            rej,
                            &std::collections::BTreeMap::new(),
                            &optional_vars,
                            &cmd_ref_fields,
                            &err_reply,
                        )?;
                        writeln!(
                        out,
                        "                let Some({var_id}) = state.{tbl_id}.get(&({key_rust})) else {{\n\
                             return Verdict::Reject({rej_expr});\n\
                         }};"
                    )
                    .unwrap();
                    } else {
                        optional_vars.insert(var_id.clone());
                        writeln!(
                            out,
                            "                let {var_id} = state.{tbl_id}.get(&({key_rust}));"
                        )
                        .unwrap();
                    }
                }
            }

            for req in &rule.require {
                let cond = translate_expr(&req.check, &optional_vars, &cmd_ref_fields, &err_reply)?;
                let rej_expr = format_reply_ctor(
                    schema,
                    &req.reject,
                    &req.with,
                    &optional_vars,
                    &cmd_ref_fields,
                    &err_reply,
                )?;
                writeln!(
                    out,
                    "                if !({cond}) {{\n\
                     return Verdict::Reject({rej_expr});\n\
                 }}"
                )
                .unwrap();
            }

            let multi_write = rule.put.len() + rule.delete.len() > 1;
            writeln!(out, "                let mut writes = Vec::new();").unwrap();
            if multi_write {
                writeln!(
                out,
                "                let mut __seen_keys: std::collections::HashSet<(u8, String)> = std::collections::HashSet::new();"
            )
            .unwrap();
            }
            for put in &rule.put {
                let tbl = schema
                    .tables
                    .iter()
                    .find(|t| t.name.eq_ignore_ascii_case(&put.table))
                    .ok_or_else(|| format!("unknown table `{}` in Tier 0 put", put.table))?;
                let tbl_variant = pascal_case(&tbl.name);
                let row_name = row_struct_name(&tbl.name);
                let key_rust =
                    translate_expr(&put.key, &optional_vars, &cmd_ref_fields, &err_reply)?;
                writeln!(out, "                let __put_key = {key_rust};").unwrap();
                if multi_write {
                    writeln!(
                    out,
                    "                if !__seen_keys.insert(({}, format!(\"{{:?}}\", __put_key))) {{\n\
                         return Verdict::Reject({err_reply});\n\
                     }}",
                    tbl.tag
                )
                .unwrap();
                }
                writeln!(
                out,
                "                writes.push(Tier0Write::{tbl_variant}(Row::Put(__put_key, {row_name} {{"
            )
            .unwrap();
                for f in &tbl.fields {
                    let fid = sanitize_ident(&f.name);
                    let val_rust = match put.set.get(&f.name) {
                        Some(expr) => {
                            translate_expr(expr, &optional_vars, &cmd_ref_fields, &err_reply)?
                        }
                        None => default_value_for_type(&f.ty),
                    };
                    writeln!(out, "                    {fid}: {val_rust},").unwrap();
                }
                writeln!(out, "                }})));").unwrap();
            }
            for del in &rule.delete {
                let tbl = schema
                    .tables
                    .iter()
                    .find(|t| t.name.eq_ignore_ascii_case(&del.table))
                    .ok_or_else(|| format!("unknown table `{}` in Tier 0 delete", del.table))?;
                let tbl_variant = pascal_case(&tbl.name);
                let key_rust =
                    translate_expr(&del.key, &optional_vars, &cmd_ref_fields, &err_reply)?;
                writeln!(out, "                let __del_key = {key_rust};").unwrap();
                if multi_write {
                    writeln!(
                    out,
                    "                if !__seen_keys.insert(({}, format!(\"{{:?}}\", __del_key))) {{\n\
                         return Verdict::Reject({err_reply});\n\
                     }}",
                    tbl.tag
                )
                .unwrap();
                }
                writeln!(
                out,
                "                writes.push(Tier0Write::{tbl_variant}(Row::Delete(__del_key)));"
            )
            .unwrap();
            }

            let reply_expr = format_reply_ctor(
                schema,
                &rule.reply.kind,
                &rule.reply.fields,
                &optional_vars,
                &cmd_ref_fields,
                &err_reply,
            )?;
            writeln!(out, "                Verdict::Accept(writes, {reply_expr})").unwrap();
            writeln!(out, "            }}").unwrap();
        }

        writeln!(
        out,
        "        }}\n    }}\n}}\n\n\
         /// Zero-allocation native Rust `dimedb` engine for this application.\n\
         pub struct Tier0Engine {{\n\
             engine: Engine<Tier0Program>,\n\
         }}\n\n\
         impl Tier0Engine {{\n\
             pub fn open(dir: &Path, options: Options) -> Result<Self, String> {{\n\
                 let engine = Engine::<Tier0Program>::open(dir, options).map_err(|e| e.to_string())?;\n\
                 Ok(Self {{ engine }})\n\
             }}\n\n\
             pub fn start<D>(dir: D, options: Options) -> Result<Self, String>\n\
             where\n\
                 D: Dir + Clone + Send + Sync + 'static,\n\
                 D::File: Send,\n\
             {{\n\
                 let engine = Engine::<Tier0Program>::start(dir, options).map_err(|e| e.to_string())?;\n\
                 Ok(Self {{ engine }})\n\
             }}\n\n\
             pub fn call(&self, request_id: u128, cmd: Tier0Command) -> Result<Outcome<Tier0Reply>, String> {{\n\
                 self.engine.call(request_id, cmd).map_err(|e| e.to_string())\n\
             }}\n\n\
             pub fn lookup(&self, request_id: u128) -> Result<Lookup<Tier0Reply>, String> {{\n\
                 self.engine.lookup(request_id).map_err(|e| e.to_string())\n\
             }}\n\n\
             pub fn read<R>(&self, f: impl FnOnce(&Tier0State) -> R) -> R {{\n\
                 self.engine.read(f)\n\
             }}"
    )
    .unwrap();

        // Generate typed zero-copy point-read helpers for every table!
        for t in &schema.tables {
            let tid = sanitize_ident(&t.name);
            let kty = rust_type(&t.key).unwrap();
            let row_name = row_struct_name(&t.name);
            writeln!(
                out,
                "\n    pub fn get_{tid}(&self, key: &{kty}) -> Option<{row_name}> {{\n\
                 self.engine.read(|s| s.{tid}.get(key).cloned())\n\
             }}"
            )
            .unwrap();
        }
        writeln!(out, "}}\n").unwrap();

        // 6. JSON parsing helpers + `Tier0FusedState` (`impl FusedStateBackend`) so `BeboxEngine`
        //    executes directly against native `Tier0Engine` in `boxc` builds!
        writeln!(
        out,
        "fn parse_u64_json(v: &Value) -> Result<u64, String> {{\n\
             v.as_u64()\n\
                 .or_else(|| v.as_str().and_then(|s| s.parse().ok()))\n\
                 .ok_or_else(|| format!(\"expected unsigned integer, got {{v}}\"))\n\
         }}\n\
         fn parse_i64_json(v: &Value) -> Result<i64, String> {{\n\
             v.as_i64()\n\
                 .or_else(|| v.as_str().and_then(|s| s.parse().ok()))\n\
                 .ok_or_else(|| format!(\"expected signed integer, got {{v}}\"))\n\
         }}\n\
         fn parse_u128_json(v: &Value) -> Result<u128, String> {{\n\
             v.as_u64()\n\
                 .map(u128::from)\n\
                 .or_else(|| v.as_str().and_then(|s| s.parse().ok()))\n\
                 .ok_or_else(|| format!(\"expected u128, got {{v}}\"))\n\
         }}\n\
         fn parse_i128_json(v: &Value) -> Result<i128, String> {{\n\
             v.as_i64()\n\
                 .map(i128::from)\n\
                 .or_else(|| v.as_str().and_then(|s| s.parse().ok()))\n\
                 .ok_or_else(|| format!(\"expected i128, got {{v}}\"))\n\
         }}\n\n\
         pub struct Tier0FusedState {{\n\
             pub tier0: Tier0Engine,\n\
             pub schema: Arc<DynamicSchema>,\n\
         }}\n\n\
         fn tier0_get_json(s: &Tier0State, table: &str, key: &Value) -> Result<Option<Value>, String> {{"
    )
    .unwrap();

        for t in &schema.tables {
            let tid = sanitize_ident(&t.name);
            let parse_k = from_json_expr("key", &t.key);
            writeln!(
                out,
                "        if table.eq_ignore_ascii_case({:?}) {{\n\
                 let k = {parse_k}?;\n\
                 return Ok(s.{tid}.get(&k).map(|r| r.to_json()));\n\
             }}",
                t.name
            )
            .unwrap();
        }
        writeln!(
        out,
        "        Err(format!(\"unknown table `{{table}}`\"))\n    }}\n\n\
         fn tier0_list_json(s: &Tier0State, table: &str, after: Option<&Value>, limit: usize) -> Result<Value, String> {{\n\
             let cap = if limit == 0 {{ 50 }} else {{ limit.min(1000) }};"
    )
    .unwrap();

        for t in &schema.tables {
            let tid = sanitize_ident(&t.name);
            let parse_after = from_json_expr("ak", &t.key);
            let key_json = to_json_expr("(*k)", &t.key);
            writeln!(
                out,
                "        if table.eq_ignore_ascii_case({:?}) {{\n\
                 let after_k = match after {{\n\
                     Some(ak) if !ak.is_null() => Some({parse_after}?),\n\
                     _ => None,\n\
                 }};\n\
                 let mut rows = Vec::new();\n\
                 let mut last_key: Option<Value> = None;\n\
                 for (k, r) in s.{tid}.iter() {{\n\
                     if let Some(ref ak) = after_k {{\n\
                         if k <= ak {{ continue; }}\n\
                     }}\n\
                     if rows.len() >= cap {{\n\
                         return Ok(json!({{ \"rows\": rows, \"next_cursor\": last_key }}));\n\
                     }}\n\
                     let kj = {key_json};\n\
                     last_key = Some(kj.clone());\n\
                     rows.push(json!({{ \"key\": kj, \"row\": r.to_json() }}));\n\
                 }}\n\
                 return Ok(json!({{ \"rows\": rows, \"next_cursor\": Value::Null }}));\n\
             }}",
                t.name
            )
            .unwrap();
        }
        writeln!(
        out,
        "        Err(format!(\"unknown table `{{table}}`\"))\n    }}\n\n\
         fn tier0_find_json(s: &Tier0State, table: &str, index: &str, value: &Value, limit: usize) -> Result<Value, String> {{\n\
             let cap = if limit == 0 {{ 50 }} else {{ limit.min(1000) }};\n\
             let field_name = index.strip_prefix(\"by_\").unwrap_or(index);"
    )
    .unwrap();
        for t in &schema.tables {
            let tid = sanitize_ident(&t.name);
            let key_json = to_json_expr("(*k)", &t.key);
            writeln!(
                out,
                "        if table.eq_ignore_ascii_case({:?}) {{\n\
                 let mut matched = Vec::new();\n\
                 for (k, r) in s.{tid}.iter() {{\n\
                     let rj = r.to_json();\n\
                     if rj.get(field_name) == Some(value) {{\n\
                         matched.push(json!({{ \"key\": {key_json}, \"row\": rj }}));\n\
                         if matched.len() >= cap {{ break; }}\n\
                     }}\n\
                 }}\n\
                 return Ok(json!({{ \"rows\": matched }}));\n\
             }}",
                t.name
            )
            .unwrap();
        }
        writeln!(
            out,
            "        Err(format!(\"unknown table `{{table}}`\"))\n    }}\n\n\
         fn tier0_parse_cmd(command: &str, args: &Value) -> Result<Tier0Command, String> {{\n\
             Ok(match () {{"
        )
        .unwrap();

        for c in &schema.commands {
            let vname = pascal_case(&c.name);
            if c.fields.is_empty() {
                writeln!(
                    out,
                    "            _ if command.eq_ignore_ascii_case({:?}) => Tier0Command::{vname},",
                    c.name
                )
                .unwrap();
            } else {
                writeln!(
                out,
                "            _ if command.eq_ignore_ascii_case({:?}) => Tier0Command::{vname} {{",
                c.name
            )
            .unwrap();
                for f in &c.fields {
                    let fid = sanitize_ident(&f.name);
                    let get_arg = format!(
                        "args.get({:?}).ok_or_else(|| format!(\"missing required field `{}` for command `{}`\"))?",
                        f.name, f.name, c.name
                    );
                    let parsed = from_json_expr(&get_arg, &f.ty);
                    writeln!(out, "                {fid}: {parsed}?,",).unwrap();
                }
                writeln!(out, "            }},").unwrap();
            }
        }

        writeln!(
        out,
        "            _ => return Err(format!(\"unknown command `{{command}}`\")),\n\
             }})\n    }}\n\n\
         fn tier0_outcome_json(outcome: Outcome<Tier0Reply>) -> Value {{\n\
             match outcome {{\n\
                 Outcome::Done(r) => json!({{ \"outcome\": \"done\", \"reply\": r.to_json() }}),\n\
                 Outcome::Rejected(r) => json!({{ \"outcome\": \"rejected\", \"reply\": r.to_json() }}),\n\
                 Outcome::IdConflict => json!({{ \"outcome\": \"id_conflict\" }}),\n\
                 Outcome::KeyExpired => json!({{ \"outcome\": \"key_expired\" }}),\n\
                 Outcome::KeyTooNew => json!({{ \"outcome\": \"key_too_new\" }}),\n\
                 Outcome::TooLarge => json!({{ \"outcome\": \"too_large\" }}),\n\
                 Outcome::TooManyRows => json!({{ \"outcome\": \"too_many_rows\" }}),\n\
                 Outcome::TooManyIds => json!({{ \"outcome\": \"too_many_ids\" }}),\n\
                 Outcome::DiskFull => json!({{ \"outcome\": \"disk_full\" }}),\n\
                 Outcome::Unknown => json!({{ \"outcome\": \"unknown\" }}),\n\
             }}\n    }}\n\n\
         fn tier0_lookup_json(found: Lookup<Tier0Reply>) -> Value {{\n\
             match found {{\n\
                 Lookup::Done(r) => json!({{ \"state\": \"applied\", \"reply\": r.to_json() }}),\n\
                 Lookup::NotYet => json!({{ \"state\": \"not_applied\", \"retryable\": true }}),\n\
                 Lookup::Never => json!({{ \"state\": \"not_applied\", \"retryable\": false }}),\n\
                 Lookup::Forgotten => json!({{ \"state\": \"unknown\" }}),\n\
             }}\n    }}\n\n\
         fn tier0_writes_to_changes(writes: Vec<Tier0Write>) -> Vec<DynamicRowChange> {{\n\
             let mut changes = Vec::with_capacity(writes.len());\n\
             for w in writes {{\n\
                 match w {{"
    )
    .unwrap();

        for t in &schema.tables {
            let tbl_variant = pascal_case(&t.name);
            let key_json = to_json_expr("k", &t.key);
            writeln!(
                out,
                "                    Tier0Write::{tbl_variant}(Row::Put(k, r)) => {{\n\
                         changes.push(DynamicRowChange {{\n\
                             table: {:?}.to_string(),\n\
                             key: {key_json},\n\
                             row: Some(r.to_json()),\n\
                         }});\n\
                     }}\n\
                     Tier0Write::{tbl_variant}(Row::Delete(k)) => {{\n\
                         changes.push(DynamicRowChange {{\n\
                             table: {:?}.to_string(),\n\
                             key: {key_json},\n\
                             row: None,\n\
                         }});\n\
                     }}",
                t.name, t.name
            )
            .unwrap();
        }

        writeln!(
        out,
        "                }}\n\
             }}\n\
             changes\n\
         }}\n\n\
         pub struct Tier0FusedBranch {{\n\
             pub branch: Branch<Tier0Program>,\n\
         }}\n\n\
         impl FusedStateBranch for Tier0FusedBranch {{\n\
             fn base_seq(&self) -> u64 {{ self.branch.base_seq() }}\n\
             fn seq(&self) -> u64 {{ self.branch.seq() }}\n\
             fn overlay_rows(&self) -> usize {{ self.branch.diff().len() }}\n\
             fn overlay_bytes(&self) -> usize {{ self.branch.diff().len().saturating_mul(128) }}\n\
             fn get_json(&self, table: &str, key: &Value) -> Result<Option<Value>, String> {{\n\
                 tier0_get_json(self.branch.state(), table, key)\n\
             }}\n\
             fn list_json(&self, table: &str, after: Option<&Value>, limit: usize) -> Result<Value, String> {{\n\
                 tier0_list_json(self.branch.state(), table, after, limit)\n\
             }}\n\
             fn find_json(&self, table: &str, index: &str, value: &Value, limit: usize) -> Result<Value, String> {{\n\
                 tier0_find_json(self.branch.state(), table, index, value, limit)\n\
             }}\n\
             fn call_json_with_changes(\n\
                 &mut self,\n\
                 command: &str,\n\
                 request_id: u128,\n\
                 args: &Value,\n\
                 now_ms: Option<u64>,\n\
             ) -> Result<(Value, Vec<DynamicRowChange>), String> {{\n\
                 let cmd = tier0_parse_cmd(command, args)?;\n\
                 let ts_ms = now_ms.unwrap_or_else(|| {{\n\
                     std::time::SystemTime::now()\n\
                         .duration_since(std::time::UNIX_EPOCH)\n\
                         .map_or(0, |d| d.as_millis() as u64)\n\
                 }});\n\
                 let (outcome, writes) = self.branch.call_with_writes(request_id, &cmd, ts_ms);\n\
                 Ok((tier0_outcome_json(outcome), tier0_writes_to_changes(writes)))\n\
             }}\n\
             fn lookup_json(&self, request_id: u128) -> Result<Value, String> {{\n\
                 let found = self.branch.lookup(request_id).map_err(|e| format!(\"{{e:?}}\"))?;\n\
                 Ok(tier0_lookup_json(found))\n\
             }}\n\
             fn diff_json(&self) -> Result<Value, String> {{\n\
                 let changes = tier0_writes_to_changes(self.branch.diff());\n\
                 let mut by_table: std::collections::BTreeMap<String, (Vec<Value>, Vec<Value>)> = std::collections::BTreeMap::new();\n\
                 for ch in changes {{\n\
                     let entry = by_table.entry(ch.table).or_default();\n\
                     match ch.row {{\n\
                         Some(r) => entry.0.push(json!({{ \"key\": ch.key, \"row\": r }})),\n\
                         None => entry.1.push(ch.key),\n\
                     }}\n\
                 }}\n\
                 let mut tables = serde_json::Map::new();\n\
                 for (name, (puts, deletes)) in by_table {{\n\
                     tables.insert(name, json!({{ \"puts\": puts, \"deletes\": deletes }}));\n\
                 }}\n\
                 Ok(json!({{\n\
                     \"base_seq\": self.branch.base_seq(),\n\
                     \"seq\": self.branch.seq(),\n\
                     \"tables\": Value::Object(tables),\n\
                 }}))\n\
             }}\n\
             fn fork(&self) -> Result<Box<dyn FusedStateBranch>, String> {{\n\
                 Ok(Box::new(Tier0FusedBranch {{ branch: self.branch.fork() }}))\n\
             }}\n\
         }}\n\n\
         impl FusedStateBackend for Tier0FusedState {{\n\
             fn schema(&self) -> &DynamicSchema {{\n\
                 &self.schema\n\
             }}\n\n\
             fn published_seq(&self) -> u64 {{\n\
                 self.tier0.engine.published_seq()\n\
             }}\n\n\
             fn get_json(&self, table: &str, key: &Value) -> Result<Option<Value>, String> {{\n\
                 self.tier0.engine.read(|s| tier0_get_json(s, table, key))\n\
             }}\n\n\
             fn list_json(&self, table: &str, after: Option<&Value>, limit: usize) -> Result<Value, String> {{\n\
                 self.tier0.engine.read(|s| tier0_list_json(s, table, after, limit))\n\
             }}\n\n\
             fn find_json(&self, table: &str, index: &str, value: &Value, limit: usize) -> Result<Value, String> {{\n\
                 self.tier0.engine.read(|s| tier0_find_json(s, table, index, value, limit))\n\
             }}\n\n\
             fn call_json(&self, command: &str, request_id: u128, args: &Value) -> Result<Value, String> {{\n\
                 let cmd = tier0_parse_cmd(command, args)?;\n\
                 let outcome = self.tier0.call(request_id, cmd)?;\n\
                 Ok(tier0_outcome_json(outcome))\n\
             }}\n\n\
             fn lookup_json(&self, request_id: u128) -> Result<Value, String> {{\n\
                 Ok(tier0_lookup_json(self.tier0.lookup(request_id)?))\n\
             }}\n\n\
             fn fork_branch(&self) -> Result<Box<dyn FusedStateBranch>, String> {{\n\
                 Ok(Box::new(Tier0FusedBranch {{ branch: self.tier0.engine.fork_branch() }}))\n\
             }}\n\n\
             fn spawn_change_forwarder(\n\
                 &self,\n\
                 cache: Arc<ReadSetCache>,\n\
                 tx: broadcast::Sender<DynamicChangeEvent>,\n\
             ) -> Result<(), String> {{\n\
                 let mut sub = self.tier0.engine.subscribe();\n\
                 std::thread::Builder::new()\n\
                     .name(\"bebox-tier0-change-feed\".into())\n\
                     .spawn(move || {{\n\
                         while let Ok(ev) = sub.recv() {{\n\
                             let dyn_ev = DynamicChangeEvent {{\n\
                                 seq: ev.seq,\n\
                                 now_ms: ev.now_ms,\n\
                                 request_id: ev.request_id,\n\
                                 changes: tier0_writes_to_changes(ev.changes),\n\
                             }};\n\
                             cache.invalidate_change(&dyn_ev);\n\
                             let _ = tx.send(dyn_ev);\n\
                         }}\n\
                     }})\n\
                     .map(|_| ())\n\
                     .map_err(|e| format!(\"failed to spawn Tier 0 change-feed thread: {{e}}\"))\n\
             }}\n\
         }}"
    )
    .unwrap();

        Ok(out)
    }

    fn to_json_expr(val_expr: &str, ty: &str) -> String {
        match ty.trim() {
            "u128" | "i128" => format!("Value::String(({val_expr}).to_string())"),
            "()" => "Value::Null".to_string(),
            _ => format!("json!({val_expr})"),
        }
    }

    fn from_json_expr(val_expr: &str, ty: &str) -> String {
        match ty.trim() {
            "u8" => format!(
                "parse_u64_json({val_expr}).and_then(|v| u8::try_from(v).map_err(|e| e.to_string()))"
            ),
            "u16" => format!(
                "parse_u64_json({val_expr}).and_then(|v| u16::try_from(v).map_err(|e| e.to_string()))"
            ),
            "u32" => format!(
                "parse_u64_json({val_expr}).and_then(|v| u32::try_from(v).map_err(|e| e.to_string()))"
            ),
            "u64" => format!("parse_u64_json({val_expr})"),
            "u128" => format!("parse_u128_json({val_expr})"),
            "i32" => format!(
                "parse_i64_json({val_expr}).and_then(|v| i32::try_from(v).map_err(|e| e.to_string()))"
            ),
            "i64" => format!("parse_i64_json({val_expr})"),
            "i128" => format!("parse_i128_json({val_expr})"),
            "bool" => format!("{val_expr}.as_bool().ok_or_else(|| \"expected bool\".to_string())"),
            "String" | "string" | "str" => format!(
                "{val_expr}.as_str().map(String::from).ok_or_else(|| \"expected string\".to_string())"
            ),
            "bytes" | "Vec<u8>" => format!(
                "serde_json::from_value::<Vec<u8>>(({val_expr}).clone()).map_err(|e| e.to_string())"
            ),
            "()" => "Ok::<(), String>(())".to_string(),
            _ => "Err::<(), String>(\"unsupported type\".to_string())".to_string(),
        }
    }

    fn format_reply_ctor(
        schema: &DynamicSchema,
        kind: &str,
        fields: &std::collections::BTreeMap<String, String>,
        optional_vars: &BTreeSet<String>,
        cmd_fields: &BTreeSet<String>,
        err_reply: &str,
    ) -> Result<String, String> {
        let vname = pascal_case(kind);
        let rep = schema
            .replies
            .iter()
            .find(|r| r.name.eq_ignore_ascii_case(kind));
        match rep {
            Some(r) if !r.fields.is_empty() => {
                let mut parts = Vec::new();
                for f in &r.fields {
                    let fid = sanitize_ident(&f.name);
                    let val = match fields.get(&f.name) {
                        Some(e) => translate_expr(e, optional_vars, cmd_fields, err_reply)?,
                        None => default_value_for_type(&f.ty),
                    };
                    parts.push(format!("{fid}: {val}"));
                }
                Ok(format!("Tier0Reply::{vname} {{ {} }}", parts.join(", ")))
            }
            _ => Ok(format!("Tier0Reply::{vname}")),
        }
    }

    fn translate_expr(
        raw: &str,
        optional_vars: &BTreeSet<String>,
        cmd_fields: &BTreeSet<String>,
        err_reply: &str,
    ) -> Result<String, String> {
        try_translate_expr(raw, optional_vars, cmd_fields, err_reply)
            .ok_or_else(|| format!("unsupported Tier 0 rule expression `{raw}`"))
    }

    fn try_translate_expr(
        raw: &str,
        optional_vars: &BTreeSet<String>,
        cmd_fields: &BTreeSet<String>,
        err_reply: &str,
    ) -> Option<String> {
        let mut trimmed = raw.trim();
        while trimmed.starts_with('(') && trimmed.ends_with(')') && is_wrapped_in_parens(trimmed) {
            trimmed = trimmed[1..trimmed.len() - 1].trim();
        }
        if let Some((lhs, rhs)) = split_top_level(trimmed, "||") {
            return Some(format!(
                "({}) || ({})",
                try_translate_expr(lhs, optional_vars, cmd_fields, err_reply)?,
                try_translate_expr(rhs, optional_vars, cmd_fields, err_reply)?
            ));
        }
        if let Some((lhs, rhs)) = split_top_level(trimmed, "&&") {
            return Some(format!(
                "({}) && ({})",
                try_translate_expr(lhs, optional_vars, cmd_fields, err_reply)?,
                try_translate_expr(rhs, optional_vars, cmd_fields, err_reply)?
            ));
        }
        for op in ["==", "!=", ">=", "<=", ">", "<"] {
            if let Some((lhs, rhs)) = split_top_level(trimmed, op) {
                let l = lhs.trim();
                let r = rhs.trim();
                if r == "null"
                    && optional_vars.contains(&sanitize_ident(l))
                    && (op == "==" || op == "!=")
                {
                    let id = sanitize_ident(l);
                    return Some(if op == "==" {
                        format!("{id}.is_none()")
                    } else {
                        format!("{id}.is_some()")
                    });
                }
                return Some(format!(
                    "({}) {op} ({})",
                    try_translate_expr(l, optional_vars, cmd_fields, err_reply)?,
                    try_translate_expr(r, optional_vars, cmd_fields, err_reply)?
                ));
            }
        }
        if let Some((lhs, rhs)) = split_top_level(trimmed, "+") {
            return Some(format!(
                "match ({}).checked_add({}) {{ Some(__v) => __v, None => return Verdict::Reject({err_reply}) }}",
                try_translate_expr(lhs, optional_vars, cmd_fields, err_reply)?,
                try_translate_expr(rhs, optional_vars, cmd_fields, err_reply)?
            ));
        }
        if let Some((lhs, rhs)) = split_top_level(trimmed, "-") {
            return Some(format!(
                "match ({}).checked_sub({}) {{ Some(__v) => __v, None => return Verdict::Reject({err_reply}) }}",
                try_translate_expr(lhs, optional_vars, cmd_fields, err_reply)?,
                try_translate_expr(rhs, optional_vars, cmd_fields, err_reply)?
            ));
        }
        if let Some(inner) = trimmed.strip_prefix('!') {
            return Some(format!(
                "!({})",
                try_translate_expr(inner, optional_vars, cmd_fields, err_reply)?
            ));
        }
        if matches!(trimmed, "true" | "false" | "now_ms") {
            return Some(trimmed.to_string());
        }
        if trimmed
            .strip_prefix('-')
            .unwrap_or(trimmed)
            .chars()
            .all(|c| c.is_ascii_digit() || c == '_')
            && trimmed.chars().any(|c| c.is_ascii_digit())
        {
            return Some(trimmed.to_string());
        }
        if let Some(rest) = trimmed.strip_prefix("cmd.")
            && is_simple_ident(rest)
        {
            let fid = sanitize_ident(rest);
            if cmd_fields.contains(&fid) {
                return Some(format!("(*{fid}).clone()"));
            }
            return Some(fid);
        }
        if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
            let inner = &trimmed[1..trimmed.len() - 1];
            if !inner.contains('"') && !inner.contains('\\') {
                return Some(format!("{inner:?}.to_string()"));
            }
            return None;
        }
        if let Some((var_raw, field_raw)) = trimmed.split_once('.')
            && is_simple_ident(var_raw)
            && is_simple_ident(field_raw)
        {
            let var = sanitize_ident(var_raw);
            let field = sanitize_ident(field_raw);
            if optional_vars.contains(&var) {
                return None;
            }
            return Some(format!("{var}.{field}.clone()"));
        }
        None
    }

    fn is_simple_ident(s: &str) -> bool {
        let mut chars = s.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        (first.is_ascii_alphabetic() || first == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    }

    fn is_wrapped_in_parens(s: &str) -> bool {
        let bytes = s.as_bytes();
        if bytes.len() < 2 || bytes[0] != b'(' || bytes[bytes.len() - 1] != b')' {
            return false;
        }
        let mut depth = 0usize;
        let mut in_str = false;
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'"' {
                in_str = !in_str;
            } else if !in_str {
                if b == b'(' {
                    depth += 1;
                } else if b == b')' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && i + 1 < bytes.len() {
                        return false;
                    }
                }
            }
        }
        depth == 0 && !in_str
    }

    fn split_top_level<'a>(s: &'a str, op: &str) -> Option<(&'a str, &'a str)> {
        let bytes = s.as_bytes();
        let op_bytes = op.as_bytes();
        let mut depth = 0usize;
        let mut in_str = false;
        let mut last_match: Option<usize> = None;
        let mut i = 0;
        while i + op_bytes.len() <= bytes.len() {
            let c = bytes[i];
            if c == b'"' {
                in_str = !in_str;
            } else if !in_str {
                if c == b'(' {
                    depth += 1;
                } else if c == b')' {
                    depth = depth.saturating_sub(1);
                } else if depth == 0 && &bytes[i..i + op_bytes.len()] == op_bytes {
                    if op.len() == 1
                        && (op == ">" || op == "<")
                        && i + 1 < bytes.len()
                        && bytes[i + 1] == b'='
                    {
                        i += 2;
                        continue;
                    }
                    if op == "-" && s[..i].trim().is_empty() {
                        i += 1;
                        continue;
                    }
                    last_match = Some(i);
                }
            }
            i += 1;
        }
        // Returning the rightmost top-level match makes binary ops left-associative (`a - b - c` -> `(a - b) - c`).
        last_match.map(|idx| (&s[..idx], &s[idx + op_bytes.len()..]))
    }

    fn rust_type(ty: &str) -> Option<&'static str> {
        match ty.trim() {
            "u8" => Some("u8"),
            "u16" => Some("u16"),
            "u32" => Some("u32"),
            "u64" => Some("u64"),
            "u128" => Some("u128"),
            "i32" => Some("i32"),
            "i64" => Some("i64"),
            "i128" => Some("i128"),
            "bool" => Some("bool"),
            "String" | "string" | "str" => Some("String"),
            "bytes" | "Vec<u8>" => Some("Vec<u8>"),
            "()" => Some("()"),
            _ => None,
        }
    }

    fn default_value_for_type(ty: &str) -> String {
        match ty.trim() {
            "String" | "string" | "str" => "String::new()".into(),
            "bytes" | "Vec<u8>" => "Vec::new()".into(),
            "bool" => "false".into(),
            "()" => "()".into(),
            _ => "0".into(),
        }
    }

    fn row_struct_name(table: &str) -> String {
        format!("{}Row", pascal_case(table))
    }
}

#[cfg(feature = "state")]
pub use state_tier0::{can_fuse_tier0, generate_tier0_state_module};

#[cfg(any(feature = "state", feature = "sql"))]
fn pascal_case(s: &str) -> String {
    let mut out = String::new();
    let mut upper_next = true;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            if upper_next {
                out.push(ch.to_ascii_uppercase());
                upper_next = false;
            } else {
                out.push(ch);
            }
        } else {
            upper_next = true;
        }
    }
    if out.is_empty() { "Item".into() } else { out }
}

#[cfg(any(feature = "state", feature = "sql"))]
fn sanitize_ident(s: &str) -> String {
    let mut cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned.as_bytes()[0].is_ascii_digit() {
        cleaned.insert(0, '_');
    }
    match cleaned.as_str() {
        "type" | "match" | "fn" | "mod" | "ref" | "move" | "gen" | "in" | "as" | "self"
        | "Self" | "super" | "crate" | "let" | "pub" | "struct" | "enum" | "impl" | "for"
        | "loop" | "while" | "if" | "else" | "return" | "break" | "continue" | "async"
        | "await" | "const" | "dyn" | "mut" | "static" | "trait" | "try" | "unsafe" | "use"
        | "where" | "box" | "extern" | "macro" | "override" => {
            format!("r#{cleaned}")
        }
        _ => cleaned,
    }
}

/// Returns `true` if `queries` contains statically prepared `[sql.queries]` suitable
/// for Tier 0 `boxc` static SQL handler fusion via `rodedb::QueryCodegenSpec`.
#[cfg(feature = "sql")]
pub fn can_fuse_tier0_sql(queries: &[crate::config::CompiledSqlQuery]) -> bool {
    !queries.is_empty()
}

/// Generates a complete `#![forbid(unsafe_code)]` Rust source module (`tier0_sql.rs`)
/// from statically verified `rodedb::QueryCodegenSpec` descriptors (`[sql.queries]`):
/// - Constant SQL strings (`<NAME>_SQL`) and offline physical plan summaries (`<NAME>_PLAN`).
/// - Strongly typed `<PascalName>Row` structs derived from `BoundColumn` output metadata.
/// - Typed `fn <name>(host: &dyn bebox_abi::BoxHost, ...)` wrappers accepting inferred
///   parameter types (`QueryCodegenSpec::param_types`) and decoding rows directly.
#[cfg(feature = "sql")]
pub fn generate_tier0_sql_module(
    queries: &[crate::config::CompiledSqlQuery],
) -> Result<String, String> {
    if queries.is_empty() {
        return Err("no `[sql.queries]` declared for Tier 0 SQL fusion".into());
    }

    let mut out = String::with_capacity(8192);
    writeln!(
        out,
        "//! Auto-generated Tier 0 static `rodedb` SQL module synthesized by `boxc` from `rodedb::QueryCodegenSpec`.\n\
         #![forbid(unsafe_code)]\n\
         #![allow(dead_code, unused_variables, clippy::all)]\n\n\
         use bebox_abi::BoxHost;\n\
         use serde::{{Deserialize, Serialize}};\n\
         use serde_json::{{Value, json}};\n"
    )
    .unwrap();

    // Static catalog of fused query names + SQL lookup.
    let names_csv = queries
        .iter()
        .map(|q| format!("{:?}", q.name))
        .collect::<Vec<_>>()
        .join(", ");
    writeln!(
        out,
        "pub const FUSED_QUERY_NAMES: &[&str] = &[{names_csv}];\n"
    )
    .unwrap();

    writeln!(
        out,
        "pub fn query_sql(name: &str) -> Option<&'static str> {{\n    match name {{"
    )
    .unwrap();
    for q in queries {
        let upper = sanitize_const_ident(&q.name);
        writeln!(out, "        {:?} => Some({upper}_SQL),", q.name).unwrap();
    }
    writeln!(out, "        _ => None,\n    }}\n}}\n").unwrap();

    for q in queries {
        let spec = &q.codegen;
        let upper = sanitize_const_ident(&q.name);
        let fn_ident = sanitize_ident(&q.name.to_ascii_lowercase());
        let row_ident = format!("{}Row", pascal_case(&q.name));

        writeln!(
            out,
            "/// Offline physical plan: {}\n\
             pub const {upper}_SQL: &str = {:?};\n\
             pub const {upper}_PLAN: &str = {:?};\n\
             pub const {upper}_HAS_UNINDEXED_SCAN: bool = {};\n",
            spec.plan_summary.replace('\n', " "),
            spec.sql,
            spec.plan_summary,
            spec.has_unindexed_scan,
        )
        .unwrap();

        // Build parameter signature and encoding statements from `spec.param_types`.
        let mut param_sig = String::from("host: &dyn BoxHost");
        let mut param_exprs = Vec::with_capacity(spec.param_types.len());
        for (idx, pty) in spec.param_types.iter().enumerate() {
            let pname = format!("p{}", idx + 1);
            let (rust_ty, encode_expr) = sql_param_type_and_expr(*pty, &pname);
            write!(param_sig, ", {pname}: {rust_ty}").unwrap();
            param_exprs.push(encode_expr);
        }
        let params_vec_literal = format!("vec![{}]", param_exprs.join(", "));

        if spec.output_columns.is_empty() {
            // DML statement without RETURNING: emit typed `sql_exec` wrapper returning affected rows.
            writeln!(
                out,
                "pub fn {fn_ident}({param_sig}) -> Result<u64, String> {{\n\
                     let params: Vec<Value> = {params_vec_literal};\n\
                     let res = host.sql_exec({upper}_SQL, &params)?;\n\
                     Ok(res.get(\"rows_affected\").and_then(Value::as_u64).unwrap_or(0))\n\
                 }}\n"
            )
            .unwrap();
            continue;
        }

        // SELECT / DML RETURNING: emit strongly typed Row struct + decoder + query wrapper.
        let mut used_fields = BTreeSet::new();
        let mut col_fields: Vec<(String, &rodedb::BoundColumn)> =
            Vec::with_capacity(spec.output_columns.len());
        for (idx, col) in spec.output_columns.iter().enumerate() {
            let mut field = sanitize_ident(&col.name);
            if field.is_empty() || field == "_" {
                field = format!("col_{idx}");
            }
            if !used_fields.insert(field.clone()) {
                field = format!("{field}_{idx}");
                used_fields.insert(field.clone());
            }
            col_fields.push((field, col));
        }

        writeln!(
            out,
            "#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]\n\
             pub struct {row_ident} {{"
        )
        .unwrap();
        for (field, col) in &col_fields {
            let base = sql_col_rust_type(col.col_type);
            if col.nullable {
                writeln!(out, "    pub {field}: Option<{base}>,").unwrap();
            } else {
                writeln!(out, "    pub {field}: {base},").unwrap();
            }
        }
        writeln!(out, "}}\n").unwrap();

        writeln!(
            out,
            "impl {row_ident} {{\n\
                 pub fn from_json_row(row: &Value) -> Result<Self, String> {{\n\
                     let obj = row.as_object().ok_or_else(|| \"expected JSON object row\".to_string())?;\n\
                     Ok(Self {{"
        )
        .unwrap();
        for (field, col) in &col_fields {
            let decode_expr = sql_col_decode_expr(&col.name, col.col_type, col.nullable);
            writeln!(out, "            {field}: {decode_expr},").unwrap();
        }
        writeln!(out, "        }})\n    }}\n}}\n").unwrap();

        writeln!(
            out,
            "pub fn {fn_ident}({param_sig}) -> Result<Vec<{row_ident}>, String> {{\n\
                 let params: Vec<Value> = {params_vec_literal};\n\
                 let res = host.sql_query({upper}_SQL, &params)?;\n\
                 let rows = res\n\
                     .get(\"rows\")\n\
                     .and_then(Value::as_array)\n\
                     .ok_or_else(|| \"missing `rows` array in sql_query response\".to_string())?;\n\
                 let mut out = Vec::with_capacity(rows.len());\n\
                 for r in rows {{\n\
                     out.push({row_ident}::from_json_row(r)?);\n\
                 }}\n\
                 Ok(out)\n\
             }}\n"
        )
        .unwrap();
    }

    Ok(out)
}

#[cfg(feature = "sql")]
fn sanitize_const_ident(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert_str(0, "Q_");
    }
    out
}

#[cfg(feature = "sql")]
fn sql_param_type_and_expr(ty: Option<rodedb::ColumnType>, pname: &str) -> (&'static str, String) {
    match ty {
        Some(rodedb::ColumnType::Bool) => ("bool", format!("json!({pname})")),
        Some(rodedb::ColumnType::Int) | Some(rodedb::ColumnType::Timestamp) => {
            ("i64", format!("json!({pname})"))
        }
        Some(rodedb::ColumnType::UInt) => ("u64", format!("json!({pname})")),
        Some(rodedb::ColumnType::Float) => ("f64", format!("json!({pname})")),
        Some(rodedb::ColumnType::Text) => ("&str", format!("json!({pname})")),
        Some(rodedb::ColumnType::Bytes) => ("&[u8]", format!("json!({pname})")),
        Some(rodedb::ColumnType::Json) | None => ("&Value", format!("{pname}.clone()")),
    }
}

#[cfg(feature = "sql")]
fn sql_col_rust_type(ty: Option<rodedb::ColumnType>) -> &'static str {
    match ty {
        Some(rodedb::ColumnType::Bool) => "bool",
        Some(rodedb::ColumnType::Int) | Some(rodedb::ColumnType::Timestamp) => "i64",
        Some(rodedb::ColumnType::UInt) => "u64",
        Some(rodedb::ColumnType::Float) => "f64",
        Some(rodedb::ColumnType::Text) => "String",
        Some(rodedb::ColumnType::Bytes) => "Vec<u8>",
        Some(rodedb::ColumnType::Json) | None => "Value",
    }
}

#[cfg(feature = "sql")]
fn sql_col_decode_expr(col_name: &str, ty: Option<rodedb::ColumnType>, nullable: bool) -> String {
    let parse_non_null = match ty {
        Some(rodedb::ColumnType::Bool) => {
            format!(
                "v.as_bool().ok_or_else(|| format!(\"column {{:?}} expected bool\", {col_name:?}))?"
            )
        }
        Some(rodedb::ColumnType::Int) | Some(rodedb::ColumnType::Timestamp) => {
            format!(
                "v.as_i64().ok_or_else(|| format!(\"column {{:?}} expected i64\", {col_name:?}))?"
            )
        }
        Some(rodedb::ColumnType::UInt) => {
            format!(
                "v.as_u64().ok_or_else(|| format!(\"column {{:?}} expected u64\", {col_name:?}))?"
            )
        }
        Some(rodedb::ColumnType::Float) => {
            format!(
                "v.as_f64().ok_or_else(|| format!(\"column {{:?}} expected f64\", {col_name:?}))?"
            )
        }
        Some(rodedb::ColumnType::Text) => format!(
            "v.as_str().map(ToString::to_string).ok_or_else(|| format!(\"column {{:?}} expected string\", {col_name:?}))?"
        ),
        Some(rodedb::ColumnType::Bytes) => format!(
            "v.as_array().and_then(|a| a.iter().map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok())).collect::<Option<Vec<u8>>>()).ok_or_else(|| format!(\"column {{:?}} expected byte array\", {col_name:?}))?"
        ),
        Some(rodedb::ColumnType::Json) | None => "v.clone()".to_string(),
    };
    if nullable {
        format!(
            "match obj.get({col_name:?}) {{ None | Some(Value::Null) => None, Some(v) => Some({parse_non_null}) }}"
        )
    } else {
        format!(
            "{{ let v = obj.get({col_name:?}).ok_or_else(|| format!(\"missing column {{:?}}\", {col_name:?}))?; {parse_non_null} }}"
        )
    }
}
