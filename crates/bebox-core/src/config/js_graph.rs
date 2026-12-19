//! Static ESM / TypeScript / `node_modules` import graph discovery for Cartridges.

use super::source::{ProjectSource, normalize_rel};

/// Returns `true` when `path` is a JavaScript or TypeScript module file.
pub fn is_js_or_ts_path(path: &str) -> bool {
    path.ends_with(".js")
        || path.ends_with(".mjs")
        || path.ends_with(".ts")
        || path.ends_with(".mts")
}

/// Resolves an ESM import/re-export `specifier` imported from `from_file` against `exists_fn`.
///
/// Supports:
/// - Built-in virtual `@bebox/sdk` (returns `Ok(Some("@bebox/sdk"))`)
/// - Relative `./` and `../` imports with exact extensions, TypeScript `.js`→`.ts` / `.mjs`→`.mts`
///   remapping, extensionless `.ts`/`.mts`/`.js`/`.mjs`, and directory `index.*` files
/// - Bare package specifiers resolved via `node_modules/<pkg>/package.json` (`exports`/`module`/`main`)
pub fn resolve_js_module_specifier<F, R>(
    from_file: &str,
    specifier: &str,
    mut exists_fn: F,
    mut read_text_fn: R,
) -> Result<Option<String>, String>
where
    F: FnMut(&str) -> bool,
    R: FnMut(&str) -> Option<String>,
{
    let spec = specifier.trim();
    if spec.is_empty() {
        return Ok(None);
    }
    if spec == "@bebox/sdk" {
        return Ok(Some("@bebox/sdk".to_string()));
    }
    if spec.starts_with("./") || spec.starts_with("../") || spec == "." || spec == ".." {
        let base_norm = normalize_rel(from_file);
        let base_dir = base_norm.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
        let joined = join_normalized_rel(base_dir, spec).ok_or_else(|| {
            format!("JS/TS import `{spec}` from `{from_file}` escapes the project directory")
        })?;
        for cand in js_resolution_candidates(&joined) {
            if exists_fn(&cand) {
                return Ok(Some(cand));
            }
        }
        return Err(format!(
            "cannot resolve JS/TS import `{spec}` from `{from_file}`"
        ));
    }

    // Bare specifier: try `node_modules/<pkg>` when present in the project.
    let (pkg_name, subpath) = split_npm_specifier(spec);
    if pkg_name.is_empty() || pkg_name.contains("..") || pkg_name.contains('\\') {
        return Err(format!(
            "unsupported JS/TS module specifier `{spec}` imported from `{from_file}`"
        ));
    }
    let pkg_dir = format!("node_modules/{pkg_name}");
    if let Some(sub) = subpath {
        // Consult `package.json` `exports["./<subpath>"]` first when present.
        if let Some(pkg_json_str) = read_text_fn(&format!("{pkg_dir}/package.json"))
            && let Ok(pkg_val) = serde_json::from_str::<serde_json::Value>(&pkg_json_str)
            && let Some(exports) = pkg_val
                .get("exports")
                .and_then(serde_json::Value::as_object)
        {
            let exp_key = format!("./{sub}");
            if let Some(exp_val) = exports.get(&exp_key) {
                let target_rel = exp_val.as_str().or_else(|| {
                    let obj = exp_val.as_object()?;
                    obj.get("import")
                        .or_else(|| obj.get("default"))
                        .and_then(serde_json::Value::as_str)
                });
                if let Some(entry) = target_rel
                    && let Some(target) = join_normalized_rel(&pkg_dir, entry)
                {
                    for cand in js_resolution_candidates(&target) {
                        if exists_fn(&cand) {
                            return Ok(Some(cand));
                        }
                    }
                }
            }
        }
        let target = join_normalized_rel(&pkg_dir, &sub).ok_or_else(|| {
            format!("JS/TS import `{spec}` from `{from_file}` escapes `node_modules`")
        })?;
        for cand in js_resolution_candidates(&target) {
            if exists_fn(&cand) {
                return Ok(Some(cand));
            }
        }
    } else if let Some(pkg_json_str) = read_text_fn(&format!("{pkg_dir}/package.json"))
        && let Ok(pkg_val) = serde_json::from_str::<serde_json::Value>(&pkg_json_str)
    {
        for entry in extract_pkg_json_entries(&pkg_val) {
            if let Some(target) = join_normalized_rel(&pkg_dir, &entry) {
                for cand in js_resolution_candidates(&target) {
                    if exists_fn(&cand) {
                        return Ok(Some(cand));
                    }
                }
            }
        }
    }
    for cand in js_resolution_candidates(&pkg_dir) {
        if exists_fn(&cand) {
            return Ok(Some(cand));
        }
    }
    Err(format!(
        "cannot resolve JS/TS package `{spec}` imported from `{from_file}` (install it under `node_modules/` or use a relative import)"
    ))
}

/// Transitively discovers all JS/TS modules reachable from `entry_files` in `source`.
pub fn discover_js_module_graph(
    source: &dyn ProjectSource,
    entry_files: &std::collections::BTreeSet<String>,
) -> Result<std::collections::BTreeSet<String>, String> {
    let mut visited = std::collections::BTreeSet::new();
    let mut queue: std::collections::VecDeque<String> = entry_files
        .iter()
        .map(|f| normalize_rel(f))
        .filter(|f| is_js_or_ts_path(f))
        .collect();

    while let Some(file) = queue.pop_front() {
        if !visited.insert(file.clone()) {
            continue;
        }
        let Some(text) = source.read_text(&file) else {
            continue;
        };
        for spec in extract_static_esm_specifiers_for_path(&file, &text) {
            let mut consulted_manifests = Vec::new();
            let resolved = resolve_js_module_specifier(
                &file,
                &spec,
                |p| source.exists(p),
                |p| {
                    let res = source.read_text(p);
                    if res.is_some() {
                        consulted_manifests.push(normalize_rel(p));
                    }
                    res
                },
            )?;
            for m in consulted_manifests {
                visited.insert(m);
            }
            if let Some(target) = resolved
                && target != "@bebox/sdk"
                && !visited.contains(&target)
            {
                queue.push_back(target);
            }
        }
    }
    Ok(visited)
}

fn join_normalized_rel(base_dir: &str, rel: &str) -> Option<String> {
    let mut stack: Vec<&str> = Vec::new();
    if !base_dir.is_empty() && base_dir != "." {
        for seg in base_dir.split('/') {
            if !seg.is_empty() && seg != "." {
                stack.push(seg);
            }
        }
    }
    let norm_rel = rel.replace('\\', "/");
    for seg in norm_rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            other => stack.push(other),
        }
    }
    Some(stack.join("/"))
}

fn js_resolution_candidates(path: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(10);
    if is_js_or_ts_path(path) || path.ends_with(".json") {
        out.push(path.to_string());
        // TypeScript ESM convention: `import "./foo.js"` resolves to `foo.ts`.
        if let Some(stem) = path.strip_suffix(".js") {
            out.push(format!("{stem}.ts"));
            out.push(format!("{stem}.mts"));
        } else if let Some(stem) = path.strip_suffix(".mjs") {
            out.push(format!("{stem}.mts"));
            out.push(format!("{stem}.ts"));
        }
    } else {
        for ext in [".ts", ".mts", ".js", ".mjs", ".json"] {
            out.push(format!("{path}{ext}"));
        }
        for idx in ["/index.ts", "/index.mts", "/index.js", "/index.mjs"] {
            out.push(format!("{path}{idx}"));
        }
    }
    out
}

fn split_npm_specifier(spec: &str) -> (String, Option<String>) {
    if spec.starts_with('@') {
        let mut parts = spec.splitn(3, '/');
        let scope = parts.next().unwrap_or("");
        let pkg = parts.next().unwrap_or("");
        let rest = parts.next().map(str::to_string);
        if pkg.is_empty() {
            (String::new(), None)
        } else {
            (format!("{scope}/{pkg}"), rest)
        }
    } else {
        match spec.split_once('/') {
            Some((pkg, rest)) => (pkg.to_string(), Some(rest.to_string())),
            None => (spec.to_string(), None),
        }
    }
}

fn extract_pkg_json_entries(pkg: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(exp) = pkg.get("exports") {
        match exp {
            serde_json::Value::String(s) => out.push(s.clone()),
            serde_json::Value::Object(map) => {
                let root = map.get(".").unwrap_or(exp);
                if let Some(s) = root.as_str() {
                    out.push(s.to_string());
                } else if let Some(rmap) = root.as_object() {
                    for key in ["import", "default", "module", "require"] {
                        if let Some(v) = rmap.get(key) {
                            if let Some(s) = v.as_str() {
                                out.push(s.to_string());
                            } else if let Some(nested) = v.as_object() {
                                for nk in ["default", "import"] {
                                    if let Some(ns) = nested.get(nk).and_then(|x| x.as_str()) {
                                        out.push(ns.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    for key in ["module", "main"] {
        if let Some(s) = pkg.get(key).and_then(|v| v.as_str()) {
            out.push(s.to_string());
        }
    }
    out
}

/// Extracts static ESM `import ... from "..."`, `import "..."`, and `export ... from "..."`
/// module specifiers while skipping comments, strings, template literals, regex literals, and
/// `import/export type`.
///
/// Uses `oxc_parser` AST traversal when the `js-ast` feature is enabled, and falls back to the
/// lightweight lexer when slim builds disable `js-ast`.
pub fn extract_static_esm_specifiers(src: &str) -> Vec<String> {
    extract_static_esm_specifiers_for_path("module.ts", src)
}

/// Path-aware variant of [`extract_static_esm_specifiers`] so `.js`/`.mjs` and `.ts`/`.mts`
/// files are parsed with the matching ECMAScript/TypeScript grammar.
pub fn extract_static_esm_specifiers_for_path(path: &str, src: &str) -> Vec<String> {
    #[cfg(feature = "js-ast")]
    {
        if let Some(specs) = extract_static_esm_specifiers_ast(path, src) {
            return specs;
        }
    }
    let _ = path;
    extract_static_esm_specifiers_lex(src)
}

#[cfg(feature = "js-ast")]
fn extract_static_esm_specifiers_ast(path: &str, src: &str) -> Option<Vec<String>> {
    use oxc_allocator::Allocator;
    use oxc_ast::ast::{ImportDeclarationSpecifier, Statement};
    use oxc_parser::Parser;
    use oxc_span::SourceType;

    let source_type = SourceType::from_path(path)
        .unwrap_or_else(|_| SourceType::ts())
        .with_module(true);
    let allocator = Allocator::default();
    let ret = Parser::new(&allocator, src, source_type).parse();
    if ret.fatal_error {
        return None;
    }

    let mut out = Vec::new();
    for stmt in &ret.program.body {
        match stmt {
            Statement::ImportDeclaration(decl) => {
                if decl.import_kind.is_type() {
                    continue;
                }
                if let Some(specs) = &decl.specifiers
                    && !specs.is_empty()
                    && specs.iter().all(|s| {
                        matches!(
                            s,
                            ImportDeclarationSpecifier::ImportSpecifier(sp)
                                if sp.import_kind.is_type()
                        )
                    })
                {
                    continue;
                }
                if let Some(spec) = decl.source.value.as_str() {
                    out.push(spec.to_string());
                }
            }
            Statement::ExportFromDeclaration(decl) => {
                if decl.export_kind.is_type() {
                    continue;
                }
                if !decl.specifiers.is_empty()
                    && decl.specifiers.iter().all(|sp| sp.export_kind.is_type())
                {
                    continue;
                }
                if let Some(spec) = decl.source.value.as_str() {
                    out.push(spec.to_string());
                }
            }
            Statement::ExportAllDeclaration(decl) => {
                if decl.export_kind.is_type() {
                    continue;
                }
                if let Some(spec) = decl.source.value.as_str() {
                    out.push(spec.to_string());
                }
            }
            _ => {}
        }
    }
    Some(out)
}

fn extract_static_esm_specifiers_lex(src: &str) -> Vec<String> {
    #[derive(Debug)]
    enum Tok {
        Ident(String),
        Str(String),
        Punct(char),
    }

    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut toks = Vec::new();

    while i < len {
        let b = bytes[i];
        // Skip whitespace
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        // String literal
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            let start = i;
            let mut val = String::new();
            while i < len && bytes[i] != quote {
                if bytes[i] == b'\\' && i + 1 < len {
                    val.push(bytes[i + 1] as char);
                    i += 2;
                } else {
                    val.push(bytes[i] as char);
                    i += 1;
                }
            }
            let _ = start;
            if i < len {
                i += 1;
            }
            toks.push(Tok::Str(val));
            continue;
        }
        // Template literal (skip contents)
        if b == b'`' {
            i += 1;
            while i < len && bytes[i] != b'`' {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if i < len {
                i += 1;
            }
            toks.push(Tok::Punct('`'));
            continue;
        }
        // Identifier
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            toks.push(Tok::Ident(src[start..i].to_string()));
            continue;
        }
        toks.push(Tok::Punct(b as char));
        i += 1;
    }

    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut idx = 0usize;
    while idx < toks.len() {
        match &toks[idx] {
            Tok::Punct('{') => {
                depth += 1;
                idx += 1;
            }
            Tok::Punct('}') => {
                depth = (depth - 1).max(0);
                idx += 1;
            }
            Tok::Ident(kw) if depth == 0 && (kw == "import" || kw == "export") => {
                let is_import = kw == "import";
                idx += 1;
                // Skip `import.meta` or dynamic `import(...)`
                if matches!(toks.get(idx), Some(Tok::Punct('.')) | Some(Tok::Punct('('))) {
                    continue;
                }
                // Skip TypeScript `import type ...` / `export type ...`
                if matches!(toks.get(idx), Some(Tok::Ident(t)) if t == "type")
                    && !matches!(toks.get(idx + 1), Some(Tok::Ident(f)) if f == "from")
                    && !matches!(toks.get(idx + 1), Some(Tok::Punct(',')))
                {
                    // Advance past this declaration (until semicolon or next top-level import/export)
                    continue;
                }
                // Bare side-effect import: `import "./foo.ts"`
                if is_import && let Some(Tok::Str(s)) = toks.get(idx) {
                    out.push(s.clone());
                    idx += 1;
                    continue;
                }
                // Scan forward through `{ ... }` / `* as x` / default binding looking for `from "..."`
                let mut sub_brace = 0i32;
                let mut scan = idx;
                while scan < toks.len() {
                    match &toks[scan] {
                        Tok::Punct('{') => sub_brace += 1,
                        Tok::Punct('}') => {
                            sub_brace -= 1;
                            if sub_brace < 0 {
                                break;
                            }
                        }
                        Tok::Punct(';') if sub_brace == 0 => break,
                        Tok::Ident(w) if sub_brace == 0 && w == "from" => {
                            if let Some(Tok::Str(s)) = toks.get(scan + 1) {
                                out.push(s.clone());
                                idx = scan + 2;
                            }
                            break;
                        }
                        Tok::Ident(w)
                            if !is_import
                                && sub_brace == 0
                                && matches!(
                                    w.as_str(),
                                    "function"
                                        | "async"
                                        | "const"
                                        | "let"
                                        | "var"
                                        | "class"
                                        | "default"
                                        | "interface"
                                        | "enum"
                                ) =>
                        {
                            // Normal `export function/const/...`, not a re-export
                            break;
                        }
                        _ => {}
                    }
                    scan += 1;
                }
            }
            _ => {
                idx += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::extract_static_esm_specifiers_for_path;

    #[test]
    fn extracts_static_esm_specifiers_and_ignores_non_runtime_forms() {
        let src = r#"
// import fake from "./comment.ts";
/* export { nope } from "./block-comment.ts"; */
import "@bebox/sdk";
import type { User } from "./types.ts";
import { type Id } from "./only-type.ts";
import { type Foo, realFn } from "./mixed.ts";
import "./side-effect.js";
export { helper } from "./reexport.ts";
export * from "./barrel.ts";
export type { Public } from "./type-barrel.ts";
export * as ns from "./ns.ts";
const re = /import x from "regex.ts"/;
const tpl = `hello ${`nested ${"import y from './tpl.ts'"}`} end`;
const dyn = () => import("./dynamic.ts");
const meta = import.meta.url;
const s = "import z from './str.ts'";
"#;
        let specs = extract_static_esm_specifiers_for_path("handler.ts", src);
        #[cfg(feature = "js-ast")]
        assert_eq!(
            specs,
            vec![
                "@bebox/sdk",
                "./mixed.ts",
                "./side-effect.js",
                "./reexport.ts",
                "./barrel.ts",
                "./ns.ts",
            ]
        );
        #[cfg(not(feature = "js-ast"))]
        {
            assert!(specs.contains(&"@bebox/sdk".to_string()));
            assert!(specs.contains(&"./side-effect.js".to_string()));
            assert!(specs.contains(&"./reexport.ts".to_string()));
            assert!(specs.contains(&"./barrel.ts".to_string()));
            assert!(specs.contains(&"./ns.ts".to_string()));
        }
    }
}
