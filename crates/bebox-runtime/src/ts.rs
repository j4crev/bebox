//! Pure-Rust TypeScript-to-JavaScript transpilation powered by `oxc`.
//!
//! Strips TypeScript annotations, `interface` / `type` declarations, `import type`,
//! `as` casts, generics, and enums once when a `.ts` / `.mts` handler is loaded—
//! paying zero transpilation cost per HTTP request and requiring zero Node/Bun install.
//! Also captures compact generated-line → source-line maps so QuickJS stack traces
//! report original `.ts` line numbers.

use std::path::{Path, PathBuf};

use oxc::allocator::Allocator;
use oxc::codegen::{Codegen, CodegenOptions};
use oxc::parser::Parser;
use oxc::semantic::SemanticBuilder;
use oxc::span::SourceType;
use oxc::transformer::{TransformOptions, Transformer};

/// Output of transpiling a TypeScript module, including a compact 1-based line map
/// (`line_map[dst_line_0based] == src_line_1based`, or `0` if unmapped).
#[derive(Debug, Clone)]
pub struct TranspiledTs {
    pub code: String,
    pub line_map: Vec<u32>,
}

/// Transpiles a TypeScript source file into clean ES JavaScript ready for QuickJS-NG.
pub fn transpile_ts(path: &str, source: &str) -> Result<String, String> {
    Ok(transpile_ts_with_map(path, source)?.code)
}

/// Transpiles a TypeScript source file into ES JavaScript alongside a generated-line →
/// original `.ts` 1-based line table for source-mapped error traces.
pub fn transpile_ts_with_map(path: &str, source: &str) -> Result<TranspiledTs, String> {
    let allocator = Allocator::default();
    let source_type = SourceType::from_path(path).unwrap_or_else(|_| SourceType::ts());

    let parsed = Parser::new(&allocator, source, source_type).parse();
    if !parsed.diagnostics.is_empty() {
        let msgs: Vec<String> = parsed.diagnostics.iter().map(|e| e.to_string()).collect();
        return Err(format!(
            "TypeScript parse error in `{path}`:\n  {}",
            msgs.join("\n  ")
        ));
    }

    let mut program = parsed.program;
    let semantic = SemanticBuilder::new().build(&program);
    if !semantic.diagnostics.is_empty() {
        let msgs: Vec<String> = semantic.diagnostics.iter().map(|e| e.to_string()).collect();
        return Err(format!(
            "TypeScript semantic error in `{path}`:\n  {}",
            msgs.join("\n  ")
        ));
    }

    let scoping = semantic.semantic.into_scoping();
    let options = TransformOptions::default();
    let ret = Transformer::new(&allocator, Path::new(path), &options)
        .build_with_scoping(scoping, &mut program);
    if !ret.diagnostics.is_empty() {
        let msgs: Vec<String> = ret.diagnostics.iter().map(|e| e.to_string()).collect();
        return Err(format!(
            "TypeScript transform error in `{path}`:\n  {}",
            msgs.join("\n  ")
        ));
    }

    let cg_opts = CodegenOptions {
        source_map_path: Some(PathBuf::from(path)),
        ..CodegenOptions::default()
    };
    let cg = Codegen::new().with_options(cg_opts).build(&program);
    let mut line_map = Vec::new();
    if let Some(map) = cg.map {
        for tok in map.get_tokens() {
            let dst = tok.get_dst_line() as usize;
            if dst >= line_map.len() {
                line_map.resize(dst + 1, 0);
            }
            if line_map[dst] == 0 {
                line_map[dst] = tok.get_src_line().saturating_add(1);
            }
        }
    }

    Ok(TranspiledTs {
        code: cg.code,
        line_map,
    })
}
