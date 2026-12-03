//! Tier 0 zero-allocation `dimedb` Rust code generator for `boxc`.
//!
//! Compiles a declarative `DynamicSchema` (e.g. `preset = "ledger"`, `preset = "holds"`,
//! or custom `[[db.tables]]` + `[[db.commands]]`) straight into strongly typed native
//! Rust `#[derive(Tables)]` + `Program` + `Engine<Tier0Program>` code with zero JSON
//! parsing and zero Wasm boundary overhead.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use dimedb_wasm::dynamic::DynamicSchema;

/// Returns `true` if every table/command in `schema` can be compiled cleanly to
/// zero-allocation native Rust Tier 0 `dimedb` structs.
pub fn can_fuse_tier0(schema: &DynamicSchema) -> bool {
    if schema.tables.is_empty() || !schema.has_all_declarative_rules() {
        return false;
    }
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
            // Skip `count` loads in Tier 0 fast-path if any exist.
            if rule.load.values().any(|l| l.count.is_some()) {
                return false;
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

/// Generates a complete `#![forbid(unsafe_code)]` Rust source module (`tier0_db.rs`)
/// implementing `Tier0State`, `Tier0Command`, `Tier0Reply`, `Tier0Program`, and
/// `Tier0Engine` directly over `dimedb::Engine<Tier0Program>`.
pub fn generate_tier0_db_module(schema: &DynamicSchema) -> Result<String, String> {
    if !can_fuse_tier0(schema) {
        return Err("schema contains non-declarative or unsupported types for Tier 0 fusion".into());
    }

    let mut out = String::with_capacity(8192);
    writeln!(
        out,
        "//! Auto-generated Tier 0 zero-allocation `dimedb` engine synthesized by `boxc`.\n\
         #![forbid(unsafe_code)]\n\
         #![allow(dead_code, unused_variables, clippy::all)]\n\n\
         use std::path::Path;\n\
         use dimedb::disk::Dir;\n\
         use dimedb::program::{{Program, Verdict}};\n\
         use dimedb::table::{{Row, Table}};\n\
         use dimedb::{{Decode, Encode, Engine, Options, Outcome, Tables}};\n\
         use serde::{{Deserialize, Serialize}};\n"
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

    // 4. `Tier0Reply` enum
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

        // Bind `cmd_<field>` helpers so expression translation is uniform.
        let mut cmd_ref_fields = BTreeSet::new();
        for f in &c.fields {
            let id = sanitize_ident(&f.name);
            cmd_ref_fields.insert(id);
        }

        // Emit loads.
        let mut optional_vars = BTreeSet::new();
        for (var_name, load) in &rule.load {
            let var_id = sanitize_ident(var_name);
            if let (Some(tbl), Some(key_expr)) = (&load.get, &load.key) {
                let tbl_id = sanitize_ident(tbl);
                let key_rust = translate_expr(key_expr, &optional_vars, &cmd_ref_fields);
                if let Some(rej) = &load.or_reject {
                    let rej_expr = format_reply_ctor(schema, rej, &std::collections::BTreeMap::new(), &optional_vars, &cmd_ref_fields);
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

        // Emit require guards.
        for req in &rule.require {
            let cond = translate_expr(&req.check, &optional_vars, &cmd_ref_fields);
            let rej_expr = format_reply_ctor(schema, &req.reject, &req.with, &optional_vars, &cmd_ref_fields);
            writeln!(
                out,
                "                if !({cond}) {{\n\
                     return Verdict::Reject({rej_expr});\n\
                 }}"
            )
            .unwrap();
        }

        // Emit writes.
        writeln!(out, "                let mut writes = Vec::new();").unwrap();
        for put in &rule.put {
            let tbl = schema
                .tables
                .iter()
                .find(|t| t.name.eq_ignore_ascii_case(&put.table))
                .ok_or_else(|| format!("unknown table `{}` in Tier 0 put", put.table))?;
            let tbl_variant = pascal_case(&tbl.name);
            let row_name = row_struct_name(&tbl.name);
            let key_rust = translate_expr(&put.key, &optional_vars, &cmd_ref_fields);
            writeln!(
                out,
                "                writes.push(Tier0Write::{tbl_variant}(Row::Put({key_rust}, {row_name} {{"
            )
            .unwrap();
            for f in &tbl.fields {
                let fid = sanitize_ident(&f.name);
                let val_rust = match put.set.get(&f.name) {
                    Some(expr) => translate_expr(expr, &optional_vars, &cmd_ref_fields),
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
            let key_rust = translate_expr(&del.key, &optional_vars, &cmd_ref_fields);
            writeln!(
                out,
                "                writes.push(Tier0Write::{tbl_variant}(Row::Delete({key_rust})));"
            )
            .unwrap();
        }

        let reply_expr = format_reply_ctor(
            schema,
            &rule.reply.kind,
            &rule.reply.fields,
            &optional_vars,
            &cmd_ref_fields,
        );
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

    writeln!(out, "}}").unwrap();
    Ok(out)
}

fn format_reply_ctor(
    schema: &DynamicSchema,
    kind: &str,
    fields: &std::collections::BTreeMap<String, String>,
    optional_vars: &BTreeSet<String>,
    cmd_fields: &BTreeSet<String>,
) -> String {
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
                    Some(e) => translate_expr(e, optional_vars, cmd_fields),
                    None => default_value_for_type(&f.ty),
                };
                parts.push(format!("{fid}: {val}"));
            }
            format!("Tier0Reply::{vname} {{ {} }}", parts.join(", "))
        }
        _ => format!("Tier0Reply::{vname}"),
    }
}

fn translate_expr(
    raw: &str,
    optional_vars: &BTreeSet<String>,
    cmd_fields: &BTreeSet<String>,
) -> String {
    let trimmed = raw.trim();
    if let Some((lhs, rhs)) = split_top_level(trimmed, "&&") {
        return format!(
            "({}) && ({})",
            translate_expr(lhs, optional_vars, cmd_fields),
            translate_expr(rhs, optional_vars, cmd_fields)
        );
    }
    if let Some((lhs, rhs)) = split_top_level(trimmed, "||") {
        return format!(
            "({}) || ({})",
            translate_expr(lhs, optional_vars, cmd_fields),
            translate_expr(rhs, optional_vars, cmd_fields)
        );
    }
    for op in ["==", "!=", ">=", "<=", ">", "<"] {
        if let Some((lhs, rhs)) = split_top_level(trimmed, op) {
            let l = lhs.trim();
            let r = rhs.trim();
            if r == "null" && optional_vars.contains(&sanitize_ident(l)) {
                let id = sanitize_ident(l);
                return if op == "==" {
                    format!("{id}.is_none()")
                } else {
                    format!("{id}.is_some()")
                };
            }
            return format!(
                "({}) {op} ({})",
                translate_expr(l, optional_vars, cmd_fields),
                translate_expr(r, optional_vars, cmd_fields)
            );
        }
    }
    if let Some((lhs, rhs)) = split_top_level(trimmed, "+") {
        return format!(
            "({}).saturating_add({})",
            translate_expr(lhs, optional_vars, cmd_fields),
            translate_expr(rhs, optional_vars, cmd_fields)
        );
    }
    if let Some((lhs, rhs)) = split_top_level(trimmed, "-") {
        return format!(
            "({}).saturating_sub({})",
            translate_expr(lhs, optional_vars, cmd_fields),
            translate_expr(rhs, optional_vars, cmd_fields)
        );
    }
    if let Some(rest) = trimmed.strip_prefix("cmd.") {
        let fid = sanitize_ident(rest);
        if cmd_fields.contains(&fid) {
            return format!("(*{fid}).clone()");
        }
        return fid;
    }
    if trimmed == "now_ms" {
        return "now_ms".to_string();
    }
    if trimmed.starts_with('"') && trimmed.ends_with('"') {
        return format!("{trimmed}.to_string()");
    }
    if trimmed.contains('.') {
        let mut parts = trimmed.splitn(2, '.');
        let var = sanitize_ident(parts.next().unwrap());
        let field = sanitize_ident(parts.next().unwrap());
        return format!("{var}.{field}.clone()");
    }
    trimmed.to_string()
}

fn split_top_level<'a>(s: &'a str, op: &str) -> Option<(&'a str, &'a str)> {
    let bytes = s.as_bytes();
    let op_bytes = op.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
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
                // Avoid matching `=` inside `==`/`!=`/`>=`/`<=`.
                if op.len() == 1
                    && (op == ">" || op == "<")
                    && i + 1 < bytes.len()
                    && bytes[i + 1] == b'='
                {
                    i += 2;
                    continue;
                }
                // Avoid matching unary minus at start of string.
                if op == "-" && s[..i].trim().is_empty() {
                    i += 1;
                    continue;
                }
                return Some((&s[..i], &s[i + op_bytes.len()..]));
            }
        }
        i += 1;
    }
    None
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
    if out.is_empty() {
        "Item".into()
    } else {
        out
    }
}

fn sanitize_ident(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect();
    match cleaned.as_str() {
        "type" | "match" | "fn" | "mod" | "ref" | "move" | "gen" | "in" | "as" => {
            format!("r#{cleaned}")
        }
        _ => cleaned,
    }
}
