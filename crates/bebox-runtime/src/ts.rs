//! Pure-Rust TypeScript-to-JavaScript transpilation powered by `oxc`.
//!
//! Strips TypeScript annotations, `interface` / `type` declarations, `import type`,
//! `as` casts, generics, and enums once when a `.ts` / `.mts` handler is loaded—
//! paying zero transpilation cost per HTTP request and requiring zero Node/Bun install.

use std::path::Path;

use oxc::allocator::Allocator;
use oxc::codegen::Codegen;
use oxc::parser::Parser;
use oxc::semantic::SemanticBuilder;
use oxc::span::SourceType;
use oxc::transformer::{TransformOptions, Transformer};

/// Transpiles a TypeScript source file into clean ES JavaScript ready for QuickJS-NG.
pub fn transpile_ts(path: &str, source: &str) -> Result<String, String> {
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

    let js = Codegen::new().build(&program).code;
    Ok(js)
}
