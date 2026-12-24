// SPDX-License-Identifier: AGPL-3.0-or-later
//! Parsed Fluent catalog of one locale.

use std::collections::BTreeMap;

use fluent_syntax::ast;

use crate::render::closure;
use crate::{MAX_OPENERS_PER_FILE, SourceFile, report::Report};

/// Size limit of one catalog file.
pub(crate) const MAX_FILE_BYTES: usize = 1024 * 1024;
/// Nesting limit of placeables and selectors in one message.
const MAX_DEPTH: usize = 12;

/// Review class of a source string (26 §12.2). Taken from the English source only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// Standard labels and navigation.
    Ui,
    /// `legal`.
    Legal,
    /// `sec:critical`.
    Critical,
    /// `sec:critical tier0`.
    Tier0,
}

impl Class {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Class::Ui => "ui",
            Class::Legal => "legal",
            Class::Critical => "critical",
            Class::Tier0 => "tier0",
        }
    }
}

/// A message or term.
#[derive(Debug)]
pub(crate) struct Entry {
    pub value: Option<ast::Pattern<String>>,
    pub attributes: BTreeMap<String, ast::Pattern<String>>,
    pub class: Class,
    /// Marked `@class legal`, whatever `class` is: a string can be legal and critical.
    pub legal: bool,
}

/// What a message needs before it can be shown: the strictest class of the message and of
/// everything it references, and whether any of them is legal text.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Review {
    pub class: Class,
    pub legal: bool,
}

impl Review {
    pub(crate) fn describe(self) -> String {
        match (self.class, self.legal) {
            (Class::Legal, _) | (_, false) => self.class.as_str().to_owned(),
            (class, true) => format!("{}, legal", class.as_str()),
        }
    }
}

/// Entries by Fluent id; terms are keyed with their leading `-`.
#[derive(Debug, Default)]
pub(crate) struct Catalog {
    pub entries: BTreeMap<String, Entry>,
}

impl Catalog {
    /// Parses all files. Every problem is an error finding; broken entries are left out.
    pub(crate) fn parse(locale: &str, files: &[SourceFile], report: &mut Report) -> Catalog {
        let mut catalog = Catalog::default();
        for file in files {
            catalog.add_file(locale, file, report);
        }
        catalog
    }

    /// The review `key` needs, referenced terms and messages included.
    pub(crate) fn review(&self, key: &str) -> Review {
        let mut review = Review {
            class: Class::Ui,
            legal: false,
        };
        for entry in closure(self, key)
            .keys()
            .filter_map(|k| self.entries.get(k))
        {
            review.class = review.class.max(entry.class);
            review.legal |= entry.legal;
        }
        review
    }

    fn add_file(&mut self, locale: &str, file: &SourceFile, report: &mut Report) {
        let name = file.name.as_str();
        if file.text.len() > MAX_FILE_BYTES {
            report.error(locale, name, "too-complex", "file larger than 1 MiB");
            return;
        }
        if recursion_openers(&file.text) > MAX_OPENERS_PER_FILE {
            report.error(locale, name, "too-complex", "too many placeables or calls");
            return;
        }
        let resource = match fluent_syntax::parser::parse(file.text.clone()) {
            Ok(r) => r,
            Err((r, errors)) => {
                for e in &errors {
                    let line = file
                        .text
                        .bytes()
                        .take(e.pos.start)
                        .filter(|b| *b == b'\n')
                        .count()
                        .saturating_add(1);
                    let detail = format!("line {line}: {}", e.kind);
                    report.error(locale, name, "parse-error", &detail);
                }
                r
            }
        };
        for entry in resource.body {
            match entry {
                ast::Entry::Message(m) => {
                    self.insert(
                        locale,
                        m.id.name,
                        m.value,
                        m.attributes,
                        m.comment.as_ref(),
                        report,
                    );
                }
                ast::Entry::Term(t) => {
                    let key = format!("-{}", t.id.name);
                    self.insert(
                        locale,
                        key,
                        Some(t.value),
                        t.attributes,
                        t.comment.as_ref(),
                        report,
                    );
                }
                // A class annotation that is not attached to a message is silently ignored
                // by the runtime; reject it so a string cannot lose its class unnoticed.
                ast::Entry::Comment(c)
                | ast::Entry::GroupComment(c)
                | ast::Entry::ResourceComment(c) => {
                    if c.content.iter().any(|l| l.trim().starts_with("@class ")) {
                        report.error(locale, name, "detached-class", "@class without a message");
                    }
                }
                ast::Entry::Junk { .. } => {}
            }
        }
    }

    fn insert(
        &mut self,
        locale: &str,
        key: String,
        value: Option<ast::Pattern<String>>,
        attributes: Vec<ast::Attribute<String>>,
        comment: Option<&ast::Comment<String>>,
        report: &mut Report,
    ) {
        let (class, legal) = class_of(comment).unwrap_or_else(|unknown| {
            report.error(locale, &key, "unknown-class", &unknown);
            (Class::Tier0, false)
        });
        let mut attrs = BTreeMap::new();
        for a in attributes {
            if attrs.insert(a.id.name, a.value).is_some() {
                report.error(locale, &key, "duplicate-key", "duplicate attribute");
            }
        }
        let too_deep = value
            .iter()
            .chain(attrs.values())
            .any(|p| !within_depth(p, 0));
        if too_deep {
            report.error(locale, &key, "too-complex", "placeables nested too deeply");
            return;
        }
        let entry = Entry {
            value,
            attributes: attrs,
            class,
            legal,
        };
        if self.entries.insert(key.clone(), entry).is_some() {
            report.error(locale, &key, "duplicate-key", "defined more than once");
        }
    }
}

/// How often the text can open a level of the recursive Fluent parser: every placeable
/// `{` and every `(` that can start call arguments (after a name, possibly with blanks).
/// An upper bound on the nesting depth that string literals cannot lower.
fn recursion_openers(text: &str) -> usize {
    let mut callee = false;
    let mut n = 0usize;
    for b in text.bytes() {
        if b == b'{' || (b == b'(' && callee) {
            n = n.saturating_add(1);
        }
        if !matches!(b, b' ' | b'\r' | b'\n') {
            callee = b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
        }
    }
    n
}

/// Mirrors `candor-source-ui`'s `class_of`, adding `legal` and rejecting unknown classes.
/// Returns the strictest class and whether `legal` was among them.
fn class_of(comment: Option<&ast::Comment<String>>) -> Result<(Class, bool), String> {
    let mut class = Class::Ui;
    let mut legal = false;
    for line in comment.iter().flat_map(|c| &c.content) {
        let Some(name) = line.trim().strip_prefix("@class ") else {
            continue;
        };
        let found = match name.trim() {
            "tier0" => Class::Tier0,
            "critical" => Class::Critical,
            "legal" => Class::Legal,
            "ui" => Class::Ui,
            other => return Err(other.to_owned()),
        };
        class = class.max(found);
        legal |= found == Class::Legal;
    }
    Ok((class, legal))
}

fn within_depth(pattern: &ast::Pattern<String>, depth: usize) -> bool {
    pattern.elements.iter().all(|e| match e {
        ast::PatternElement::TextElement { .. } => true,
        ast::PatternElement::Placeable { expression } => expression_within(expression, depth),
    })
}

fn expression_within(expression: &ast::Expression<String>, depth: usize) -> bool {
    let next = depth.saturating_add(1);
    if next > MAX_DEPTH {
        return false;
    }
    match expression {
        ast::Expression::Inline(i) => inline_within(i, next),
        ast::Expression::Select { selector, variants } => {
            inline_within(selector, next) && variants.iter().all(|v| within_depth(&v.value, next))
        }
    }
}

fn inline_within(inline: &ast::InlineExpression<String>, depth: usize) -> bool {
    use ast::InlineExpression as I;
    let args_within = |args: &ast::CallArguments<String>| {
        let next = depth.saturating_add(1);
        next <= MAX_DEPTH
            && args.positional.iter().all(|a| inline_within(a, next))
            && args.named.iter().all(|a| inline_within(&a.value, next))
    };
    match inline {
        I::Placeable { expression } => expression_within(expression, depth),
        I::FunctionReference { arguments, .. } => args_within(arguments),
        I::TermReference { arguments, .. } => arguments.as_ref().is_none_or(args_within),
        _ => true,
    }
}
