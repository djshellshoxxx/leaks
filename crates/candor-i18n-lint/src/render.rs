// SPDX-License-Identifier: AGPL-3.0-or-later
//! Flattens a pattern into every string it can render to, and serializes entries for hashing.
//!
//! Checks run on the rendered alternatives, not on source text: a translation cannot hide an
//! address by splitting it across string literals, selector variants, terms or message
//! references. String escapes are decoded with the same function the runtime uses.

use std::collections::{BTreeMap, BTreeSet};

use fluent_syntax::ast;
use fluent_syntax::unicode::unescape_unicode_to_string;

use crate::catalog::Catalog;

/// Stands for a run-time value in rendered text.
pub(crate) const PLACEHOLDER: char = '\u{FFFC}';

const MAX_VARIANTS: usize = 512;
const MAX_RENDERED_BYTES: usize = 256 * 1024;
/// No real string comes near this; it bounds the cost of the content checks.
const MAX_VARIANT_BYTES: usize = 16 * 1024;
const MAX_REFERENCE_DEPTH: usize = 8;
const MAX_STEPS: usize = 20_000;

/// A placeable that must match between source and translation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Ref {
    Var(String),
    Term(String),
    Message(String),
    Function(String),
}

impl Ref {
    pub(crate) fn describe(&self) -> String {
        match self {
            Ref::Var(n) => format!("${n}"),
            Ref::Term(n) => format!("-{n}"),
            Ref::Message(n) => n.clone(),
            Ref::Function(n) => format!("{n}()"),
        }
    }
}

/// One alternative a pattern can render to.
#[derive(Debug, Clone)]
pub(crate) struct Rendered {
    pub text: String,
    /// Placeables shown in this alternative.
    pub printed: BTreeSet<Ref>,
    /// Variables used to choose this alternative.
    pub selected: BTreeSet<Ref>,
    /// Variables selected by an exact key (`one`, `0`, …): the text may omit them.
    pub exempt: BTreeSet<Ref>,
    /// Every selector took its default variant.
    pub default: bool,
}

impl Rendered {
    /// Catalog text. A literal [`PLACEHOLDER`] would pass for a run-time value, so it
    /// becomes U+FFFD, which the character rules reject.
    fn text(text: &str) -> Rendered {
        Rendered {
            text: text.replace(PLACEHOLDER, "\u{FFFD}"),
            printed: BTreeSet::new(),
            selected: BTreeSet::new(),
            exempt: BTreeSet::new(),
            default: true,
        }
    }

    fn placeholder(r: Ref) -> Rendered {
        let mut out = Rendered::text("");
        out.text.push(PLACEHOLDER);
        out.printed.insert(r);
        out
    }

    fn append(&mut self, next: &Rendered) {
        self.text.push_str(&next.text);
        self.printed.extend(next.printed.iter().cloned());
        self.selected.extend(next.selected.iter().cloned());
        self.exempt.extend(next.exempt.iter().cloned());
        self.default &= next.default;
    }
}

/// Why a pattern could not be expanded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RenderError {
    TooComplex,
    Unresolved(String),
}

struct Expander<'a> {
    catalog: &'a Catalog,
    stack: Vec<String>,
    steps: usize,
    /// Named arguments of the term call being expanded.
    locals: BTreeMap<String, Vec<Rendered>>,
    arguments: BTreeSet<String>,
}

/// What a pattern can show.
#[derive(Debug)]
pub(crate) struct Expansion {
    pub renders: Vec<Rendered>,
    /// Every term and function call argument. The lint cannot know what a function prints,
    /// and a term may print its arguments, so they are content too.
    pub arguments: BTreeSet<String>,
}

/// All alternatives of `pattern`, resolving references within `catalog`.
pub(crate) fn expand(
    catalog: &Catalog,
    pattern: &ast::Pattern<String>,
) -> Result<Expansion, RenderError> {
    let mut expander = Expander {
        catalog,
        stack: Vec::new(),
        steps: 0,
        locals: BTreeMap::new(),
        arguments: BTreeSet::new(),
    };
    let renders = expander.pattern(pattern, false)?;
    Ok(Expansion {
        renders,
        arguments: expander.arguments,
    })
}

fn bounded(list: &[Rendered]) -> Result<(), RenderError> {
    let bytes = list
        .iter()
        .fold(0usize, |n, r| n.saturating_add(r.text.len()));
    if list.len() > MAX_VARIANTS
        || bytes > MAX_RENDERED_BYTES
        || list.iter().any(|r| r.text.len() > MAX_VARIANT_BYTES)
    {
        return Err(RenderError::TooComplex);
    }
    Ok(())
}

impl Expander<'_> {
    fn pattern(
        &mut self,
        pattern: &ast::Pattern<String>,
        in_term: bool,
    ) -> Result<Vec<Rendered>, RenderError> {
        let mut out = vec![Rendered::text("")];
        bounded(&out)?;
        for element in &pattern.elements {
            self.steps = self.steps.saturating_add(1);
            if self.steps > MAX_STEPS {
                return Err(RenderError::TooComplex);
            }
            let alternatives = match element {
                ast::PatternElement::TextElement { value } => vec![Rendered::text(value)],
                ast::PatternElement::Placeable { expression } => {
                    self.expression(expression, in_term)?
                }
            };
            if out.len().saturating_mul(alternatives.len()) > MAX_VARIANTS {
                return Err(RenderError::TooComplex);
            }
            let mut next = Vec::new();
            for head in &out {
                for tail in &alternatives {
                    let mut joined = head.clone();
                    joined.append(tail);
                    next.push(joined);
                }
                bounded(&next)?;
            }
            out = next;
        }
        Ok(out)
    }

    fn expression(
        &mut self,
        expression: &ast::Expression<String>,
        in_term: bool,
    ) -> Result<Vec<Rendered>, RenderError> {
        match expression {
            ast::Expression::Inline(inline) => self.inline(inline, in_term),
            ast::Expression::Select { selector, variants } => {
                let mut vars = BTreeSet::new();
                if !in_term {
                    collect_refs(selector, &mut vars);
                }
                let mut out = Vec::new();
                for variant in variants {
                    let exact = match &variant.key {
                        ast::VariantKey::NumberLiteral { .. } => true,
                        ast::VariantKey::Identifier { name } => {
                            matches!(name.as_str(), "zero" | "one" | "two")
                        }
                    };
                    for mut r in self.pattern(&variant.value, in_term)? {
                        r.selected.extend(vars.iter().cloned());
                        if exact {
                            r.exempt.extend(vars.iter().cloned());
                        }
                        r.default &= variant.default;
                        out.push(r);
                    }
                    bounded(&out)?;
                }
                Ok(out)
            }
        }
    }

    fn inline(
        &mut self,
        inline: &ast::InlineExpression<String>,
        in_term: bool,
    ) -> Result<Vec<Rendered>, RenderError> {
        use ast::InlineExpression as I;
        Ok(match inline {
            I::StringLiteral { value } => {
                vec![Rendered::text(&unescape_unicode_to_string(value))]
            }
            I::NumberLiteral { value } => vec![Rendered::text(value)],
            I::VariableReference { id } => {
                // A term's variables come from its call arguments, not from the caller.
                if in_term && let Some(value) = self.locals.get(&id.name) {
                    return Ok(value.clone());
                }
                let mut r = Rendered::placeholder(Ref::Var(id.name.clone()));
                if in_term {
                    r.printed.clear();
                }
                vec![r]
            }
            I::FunctionReference { id, arguments } => {
                for a in &arguments.positional {
                    self.argument(a, in_term)?;
                }
                for a in &arguments.named {
                    self.argument(&a.value, in_term)?;
                }
                let mut r = Rendered::placeholder(Ref::Function(id.name.clone()));
                if !in_term {
                    collect_refs(inline, &mut r.printed);
                }
                vec![r]
            }
            I::MessageReference { id, attribute } => {
                let attribute = attribute.as_ref().map(|a| a.name.as_str());
                self.reference(&id.name, attribute, Ref::Message(id.name.clone()), in_term)?
            }
            I::TermReference {
                id,
                attribute,
                arguments,
            } => {
                let mut locals = BTreeMap::new();
                if let Some(a) = arguments {
                    // The runtime ignores positional term arguments; they are checked anyway.
                    for p in &a.positional {
                        self.argument(p, in_term)?;
                    }
                    for n in &a.named {
                        let value = self.argument(&n.value, in_term)?;
                        locals.insert(n.name.name.clone(), value);
                    }
                }
                let key = format!("-{}", id.name);
                let attribute = attribute.as_ref().map(|a| a.name.as_str());
                let outer = std::mem::replace(&mut self.locals, locals);
                let result = self.reference(&key, attribute, Ref::Term(id.name.clone()), true);
                self.locals = outer;
                result?
            }
            I::Placeable { expression } => self.expression(expression, in_term)?,
        })
    }

    /// Expands one call argument and records what it can say.
    fn argument(
        &mut self,
        inline: &ast::InlineExpression<String>,
        in_term: bool,
    ) -> Result<Vec<Rendered>, RenderError> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > MAX_STEPS {
            return Err(RenderError::TooComplex);
        }
        let value = self.inline(inline, in_term)?;
        bounded(&value)?;
        self.arguments.extend(value.iter().map(|r| r.text.clone()));
        let bytes = self
            .arguments
            .iter()
            .fold(0usize, |n, a| n.saturating_add(a.len()));
        if self.arguments.len() > MAX_VARIANTS || bytes > MAX_RENDERED_BYTES {
            return Err(RenderError::TooComplex);
        }
        Ok(value)
    }

    fn reference(
        &mut self,
        key: &str,
        attribute: Option<&str>,
        mark: Ref,
        in_term: bool,
    ) -> Result<Vec<Rendered>, RenderError> {
        let catalog = self.catalog;
        let unresolved = || RenderError::Unresolved(key.to_owned());
        let entry = catalog.entries.get(key).ok_or_else(unresolved)?;
        let target = match attribute {
            Some(a) => entry.attributes.get(a),
            None => entry.value.as_ref(),
        }
        .ok_or_else(unresolved)?;
        let id = format!("{key}.{}", attribute.unwrap_or_default());
        if self.stack.len() >= MAX_REFERENCE_DEPTH || self.stack.contains(&id) {
            return Err(RenderError::TooComplex);
        }
        self.stack.push(id);
        let result = self.pattern(target, in_term);
        self.stack.pop();
        let mut list = result?;
        for r in &mut list {
            r.printed.insert(mark.clone());
        }
        Ok(list)
    }
}

/// Variables and functions named by a selector or function call.
fn collect_refs(inline: &ast::InlineExpression<String>, out: &mut BTreeSet<Ref>) {
    use ast::InlineExpression as I;
    match inline {
        I::VariableReference { id } => {
            out.insert(Ref::Var(id.name.clone()));
        }
        I::FunctionReference { id, arguments } => {
            out.insert(Ref::Function(id.name.clone()));
            for a in &arguments.positional {
                collect_refs(a, out);
            }
            for a in &arguments.named {
                collect_refs(&a.value, out);
            }
        }
        I::TermReference { id, .. } => {
            out.insert(Ref::Term(id.name.clone()));
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------------------
// Canonical serialization (hash input). Independent of layout and comments; every node has a
// tag and every string a length prefix, so distinct trees never serialize alike.

fn put(out: &mut Vec<u8>, tag: u8, s: &str) {
    out.push(tag);
    out.extend_from_slice(&(s.len() as u64).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

/// Entry `key` followed by every entry it references, in key order. Changing a referenced
/// term therefore changes the hash of the messages that show it.
pub(crate) fn canonical(catalog: &Catalog, key: &str) -> Vec<u8> {
    let mut seen = closure(catalog, key);
    let mut out = seen.remove(key).unwrap_or_default();
    out.extend(seen.into_values().flatten());
    out
}

/// `key` and every entry it references, directly or not, each with its serialization.
pub(crate) fn closure(catalog: &Catalog, key: &str) -> BTreeMap<String, Vec<u8>> {
    let mut pending = vec![key.to_owned()];
    let mut seen: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    while let Some(k) = pending.pop() {
        if seen.contains_key(&k) {
            continue;
        }
        let mut bytes = Vec::new();
        put(&mut bytes, b'K', &k);
        if let Some(entry) = catalog.entries.get(&k) {
            if let Some(v) = &entry.value {
                bytes.push(b'V');
                pattern_bytes(v, &mut bytes, &mut pending);
            }
            for (name, p) in &entry.attributes {
                put(&mut bytes, b'A', name);
                pattern_bytes(p, &mut bytes, &mut pending);
            }
        }
        seen.insert(k, bytes);
    }
    seen
}

fn pattern_bytes(p: &ast::Pattern<String>, out: &mut Vec<u8>, refs: &mut Vec<String>) {
    out.push(b'(');
    // The parser splits text at line ends; adjacent pieces hash as one.
    let mut text = String::new();
    for e in &p.elements {
        match e {
            ast::PatternElement::TextElement { value } => text.push_str(value),
            ast::PatternElement::Placeable { expression } => {
                put(out, b'T', &text);
                text.clear();
                expression_bytes(expression, out, refs);
            }
        }
    }
    put(out, b'T', &text);
    out.push(b')');
}

fn expression_bytes(e: &ast::Expression<String>, out: &mut Vec<u8>, refs: &mut Vec<String>) {
    match e {
        ast::Expression::Inline(i) => inline_bytes(i, out, refs),
        ast::Expression::Select { selector, variants } => {
            out.push(b'S');
            inline_bytes(selector, out, refs);
            for v in variants {
                match &v.key {
                    ast::VariantKey::Identifier { name } => put(out, b'i', name),
                    ast::VariantKey::NumberLiteral { value } => put(out, b'n', value),
                }
                out.push(u8::from(v.default));
                pattern_bytes(&v.value, out, refs);
            }
            out.push(b';');
        }
    }
}

fn inline_bytes(i: &ast::InlineExpression<String>, out: &mut Vec<u8>, refs: &mut Vec<String>) {
    use ast::InlineExpression as I;
    let arguments = |a: &ast::CallArguments<String>, out: &mut Vec<u8>, refs: &mut Vec<String>| {
        out.push(b'[');
        for p in &a.positional {
            inline_bytes(p, out, refs);
        }
        for n in &a.named {
            put(out, b'N', &n.name.name);
            inline_bytes(&n.value, out, refs);
        }
        out.push(b']');
    };
    match i {
        I::StringLiteral { value } => put(out, b'"', value),
        I::NumberLiteral { value } => put(out, b'#', value),
        I::VariableReference { id } => put(out, b'$', &id.name),
        I::FunctionReference { id, arguments: a } => {
            put(out, b'F', &id.name);
            arguments(a, out, refs);
        }
        I::MessageReference { id, attribute } => {
            put(out, b'M', &id.name);
            if let Some(a) = attribute {
                put(out, b'.', &a.name);
            }
            refs.push(id.name.clone());
        }
        I::TermReference {
            id,
            attribute,
            arguments: a,
        } => {
            put(out, b'R', &id.name);
            if let Some(a) = attribute {
                put(out, b'.', &a.name);
            }
            if let Some(a) = a {
                arguments(a, out, refs);
            }
            refs.push(format!("-{}", id.name));
        }
        I::Placeable { expression } => {
            out.push(b'{');
            expression_bytes(expression, out, refs);
            out.push(b'}');
        }
    }
}
