//! Renders [`Definitions`] as `docs/policies.md`, the policy reference for
//! admins: every policy with its GPMC path, class, options (type, range,
//! default), registry key and value names, and its explain text, the same text
//! GPMC shows. The page is generated, never edited by hand; a test fails when
//! the committed file differs from what this module makes of linux.yaml.
//!
//! The output depends only on the definitions: no timestamps, and everything in
//! the order of linux.yaml (categories, then policies within each category).

use crate::defs::{Definitions, Element, Policy, PolicyClass};
use std::fmt::Write;

/// The command that rewrites docs/policies.md, named in the page and in the
/// test's failure message.
pub const REFRESH_COMMAND: &str = "LGP_BLESS=1 cargo test -p lgp-core policy_doc";

pub fn render_markdown(d: &Definitions) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "# Linux policy reference\n");
    let _ = writeln!(o, "<!-- Generated from policies/linux.yaml by `{REFRESH_COMMAND}`. Do not edit by hand. -->\n");
    let _ = writeln!(
        o,
        "Every Linux policy of lgp ({n}), as the Group Policy Management Editor shows it once `{stem}.admx` and \
         `en-US/{stem}.adml` are in the domain's Central Store. This page is generated from \
         [policies/linux.yaml](../policies/linux.yaml), the file the templates and the lgp agent are built from; \
         `lgp policies` prints the same list on a Linux computer.\n",
        n = d.policies.len(),
        stem = crate::admx::file_stem(d),
    );
    let _ = writeln!(o, "## Reading this page\n");
    let _ = writeln!(
        o,
        "* **Path**: where the policy is in the editor. Class Machine is under Computer Configuration, class User \
         under User Configuration.\n\
         * **Registry**: where a GPO's `Registry.pol` stores the policy, under `HKLM` (Computer Configuration) or \
         `HKCU` (User Configuration). The value named after the policy id is DWORD 1 when the policy is Enabled \
         and 0 when it is Disabled; it is absent when the policy is Not Configured. Each option is the value \
         `<PolicyId>_<OptionId>` under the same key. A list option is the subkey of that name, with one REG_SZ \
         value per entry: `Item1`, `Item2`, ... for a list, the name the admin typed for a name/value list. These \
         names are frozen for lgp 1.x (docs/COMPATIBILITY.md).\n\
         * **Default**: what the editor fills in when you enable the policy, and what lgp uses when a GPO stores \
         no value for the option.\n\
         * **Not Configured and Disabled**: a policy is Disabled the same as Not Configured unless its \
         description says what Disabled does. When a policy that lgp applied is no longer Enabled (Disabled, \
         Not Configured, or its GPO no longer applies), lgp undoes what it did for it: files it wrote are \
         removed, files it changed are restored, and services and kernel parameters return to their earlier \
         state. Where the description says more (packages, for example), the description applies.\n"
    );

    let _ = writeln!(o, "## Policies\n");
    let _ = writeln!(o, "| Policy | Class | Path under Linux | Id |");
    let _ = writeln!(o, "|---|---|---|---|");
    for (_, policies) in by_category(d) {
        for p in policies {
            let path = d.category_path(&p.category);
            let under = path.strip_prefix("Linux > ").or_else(|| path.strip_prefix("Linux")).unwrap_or(&path);
            let _ = writeln!(o, "| [{}](#{}) | {} | {} | `{}` |", cell(&p.name), p.id, p.class.admx(), cell(under), p.id);
        }
    }
    let _ = writeln!(o);

    for (cat, policies) in by_category(d) {
        let _ = writeln!(o, "## {}\n", inline(&d.category_path(cat)));
        for p in policies {
            policy_section(&mut o, d, p);
        }
    }
    // One trailing newline, however the last section ended.
    let trimmed = o.trim_end().len();
    o.truncate(trimmed);
    o.push('\n');
    o
}

/// Categories in linux.yaml order, each with its policies in linux.yaml order;
/// categories without policies are left out.
fn by_category(d: &Definitions) -> Vec<(&str, Vec<&Policy>)> {
    d.categories
        .iter()
        .map(|c| (c.id.as_str(), d.policies.iter().filter(|p| p.category == c.id).collect::<Vec<_>>()))
        .filter(|(_, ps)| !ps.is_empty())
        .collect()
}

fn policy_section(o: &mut String, d: &Definitions, p: &Policy) {
    let (tree, hive) = match p.class {
        PolicyClass::Machine => ("Computer Configuration", "HKLM"),
        PolicyClass::User => ("User Configuration", "HKCU"),
        PolicyClass::Both => ("Computer Configuration or User Configuration", "HKLM or HKCU"),
    };
    let key = d.policy_key(p);
    let _ = writeln!(o, "<a id=\"{}\"></a>\n", p.id);
    let _ = writeln!(o, "### {}\n", inline(&p.name));
    let _ = writeln!(o, "| | |\n|---|---|");
    let _ = writeln!(o, "| Id | `{}` |", p.id);
    let _ = writeln!(o, "| Path | {tree} > Policies > Administrative Templates > {} |", cell(&d.category_path(&p.category)));
    let _ = writeln!(o, "| Class | {} |", p.class.admx());
    let _ = writeln!(o, "| Registry | `{hive}\\{key}`, value `{}` (REG_DWORD: 1 Enabled, 0 Disabled) |", p.id);
    let _ = writeln!(o);

    if p.elements.is_empty() {
        let _ = writeln!(o, "No options: the policy is Enabled, Disabled or Not Configured.\n");
    } else {
        let _ = writeln!(o, "| Option | Type | Default | Registry value |");
        let _ = writeln!(o, "|---|---|---|---|");
        for e in &p.elements {
            let label = cell(e.label().trim_end().trim_end_matches(':'));
            let vn = Definitions::element_value_name(p, e);
            let (kind, default, reg) = match e {
                Element::Boolean { default, .. } => {
                    ("check box".to_owned(), if *default { "checked" } else { "not checked" }.to_owned(), format!("`{vn}` (REG_DWORD: 1 checked, 0 not)"))
                }
                Element::Decimal { min, max, default, .. } => (format!("number, {min} to {max}"), default.to_string(), format!("`{vn}` (REG_DWORD)")),
                Element::Text { default, .. } => {
                    ("text".to_owned(), default.as_deref().map(code).unwrap_or_else(|| "empty".to_owned()), format!("`{vn}` (REG_SZ)"))
                }
                Element::MultiText { .. } => ("multi-line text".to_owned(), "empty".to_owned(), format!("`{vn}` (REG_MULTI_SZ)")),
                Element::Enum { items, default, .. } => {
                    let choices: Vec<String> = items.iter().map(|i| format!("{} ({})", code(&i.value), cell(&i.name))).collect();
                    let it = &items[*default];
                    (
                        format!("choice: {}", choices.join(", ")),
                        format!("{} ({})", code(&it.value), cell(&it.name)),
                        format!("`{vn}` (REG_SZ: the choice's value)"),
                    )
                }
                Element::List { explicit_value: false, .. } => {
                    ("list".to_owned(), "empty".to_owned(), format!("subkey `{vn}`: values `Item1`, `Item2`, ... (REG_SZ)"))
                }
                Element::List { explicit_value: true, .. } => {
                    ("name/value list".to_owned(), "empty".to_owned(), format!("subkey `{vn}`: one REG_SZ value per name"))
                }
            };
            let _ = writeln!(o, "| {label} | {kind} | {default} | {reg} |");
        }
        let _ = writeln!(o);
    }

    o.push_str(&explain_markdown(&p.explain));
}

/// A value shown as code in a table cell. A backtick in the value would end the
/// code span, so such a value (none today) is shown as escaped text instead.
fn code(v: &str) -> String {
    if v.is_empty() || v.contains('`') {
        format!("\"{}\"", cell(v))
    } else {
        format!("`{}`", v.replace('|', "\\|"))
    }
}

/// Prose for a table cell: inline escaping plus the cell separator.
fn cell(s: &str) -> String {
    inline(s).replace('|', "\\|")
}

/// Escapes prose so Markdown shows it as written. Code spans (`...`) are kept as
/// they are; outside them, `<` (which Markdown reads as HTML, so `<uid>` would
/// vanish), `&`, backslashes, `*` and `[`/`]` are escaped, and so is a first
/// character that would make the line a heading, list item or quote.
fn inline(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    if s.starts_with(['#', '-', '+', '>']) {
        o.push('\\');
    }
    for (i, part) in s.split('`').enumerate() {
        if i > 0 {
            o.push('`');
        }
        if i % 2 == 1 {
            o.push_str(part);
            continue;
        }
        for c in part.chars() {
            match c {
                '<' => o.push_str("&lt;"),
                '&' => o.push_str("&amp;"),
                '\\' | '*' | '[' | ']' => {
                    o.push('\\');
                    o.push(c);
                }
                c => o.push(c),
            }
        }
    }
    o
}

/// The explain text as Markdown. Wrapped lines are joined into paragraphs, as
/// GPMC shows them; within a paragraph, indented lines starting with "- " are
/// list items (deeper-indented lines continue the item), and other indented
/// lines are an example kept verbatim in a code block.
fn explain_markdown(explain: &str) -> String {
    enum Block {
        Prose(String),
        Items(Vec<String>),
        Example(Vec<String>),
    }
    let mut blocks: Vec<Block> = Vec::new();
    for para in explain.trim().split("\n\n") {
        // Each paragraph of the source starts a new block.
        let mut cur: Option<Block> = None;
        let mut item_indent = 0;
        for line in para.lines().filter(|l| !l.trim().is_empty()) {
            let indent = line.len() - line.trim_start().len();
            let text = line.trim();
            if indent == 0 {
                match &mut cur {
                    Some(Block::Prose(s)) => {
                        s.push(' ');
                        s.push_str(text);
                    }
                    _ => blocks.extend(cur.replace(Block::Prose(text.to_owned()))),
                }
            } else if let Some(item) = text.strip_prefix("- ") {
                item_indent = indent;
                match &mut cur {
                    Some(Block::Items(v)) => v.push(item.to_owned()),
                    _ => blocks.extend(cur.replace(Block::Items(vec![item.to_owned()]))),
                }
            } else if indent > item_indent && matches!(cur, Some(Block::Items(_))) {
                if let Some(Block::Items(v)) = &mut cur {
                    if let Some(last) = v.last_mut() {
                        last.push(' ');
                        last.push_str(text);
                    }
                }
            } else {
                let kept = line.trim_end().get(2.min(indent)..).unwrap_or(text).to_owned();
                match &mut cur {
                    Some(Block::Example(v)) => v.push(kept),
                    _ => blocks.extend(cur.replace(Block::Example(vec![kept]))),
                }
            }
        }
        blocks.extend(cur);
    }
    let mut o = String::new();
    for b in blocks {
        match b {
            Block::Prose(s) => {
                let _ = writeln!(o, "{}\n", inline(&s));
            }
            Block::Items(v) => {
                for item in v {
                    let _ = writeln!(o, "* {}", inline(&item));
                }
                o.push('\n');
            }
            Block::Example(v) => {
                let _ = writeln!(o, "```text\n{}\n```\n", v.join("\n"));
            }
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// AC2: docs/policies.md is what this module makes of policies/linux.yaml.
    /// `LGP_BLESS=1` rewrites it instead (the command the failure names).
    #[test]
    fn policy_doc_committed_file_matches_builtin_definitions() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/policies.md");
        let want = render_markdown(Definitions::builtin());
        if std::env::var_os("LGP_BLESS").is_some() {
            std::fs::write(&path, &want).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            return;
        }
        let got = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
        if got != want {
            let at = match got.lines().zip(want.lines()).position(|(a, b)| a != b) {
                Some(i) => format!("line {}", i + 1),
                None => "the end of the file".to_owned(),
            };
            panic!(
                "{} differs from policies/linux.yaml (first difference at {at}). docs/policies.md is generated: \
                 run `{REFRESH_COMMAND}` and commit the result.",
                path.display()
            );
        }
    }

    /// AC1: every policy is on the page with its path, class, key and the value
    /// name of the policy and of each option.
    #[test]
    fn policy_doc_lists_every_policy_with_path_class_options_and_registry_names() {
        let d = Definitions::builtin();
        let doc = render_markdown(d);
        for p in &d.policies {
            let start = doc.find(&format!("<a id=\"{}\"></a>", p.id)).unwrap_or_else(|| panic!("{} has no section", p.id));
            let end = doc[start + 1..].find("<a id=").map(|i| start + 1 + i).unwrap_or(doc.len());
            let section = &doc[start..end];
            assert!(section.contains(&format!("| Id | `{}` |", p.id)), "{}", p.id);
            assert!(section.contains(&cell(&d.category_path(&p.category))), "{} path", p.id);
            assert!(section.contains(&format!("| Class | {} |", p.class.admx())), "{} class", p.id);
            assert!(section.contains(&format!("\\{}`, value `{}`", d.policy_key(p), p.id)), "{} registry", p.id);
            for e in &p.elements {
                assert!(section.contains(&format!("`{}`", Definitions::element_value_name(p, e))), "{} option {}", p.id, e.id());
            }
            assert!(doc.contains(&format!("](#{}) |", p.id)), "{} not in the index", p.id);
        }
    }

    #[test]
    fn policy_doc_is_deterministic() {
        let d = Definitions::builtin();
        assert_eq!(render_markdown(d), render_markdown(d));
    }

    #[test]
    fn explain_keeps_paragraphs_lists_and_examples() {
        let src = "Each entry opens a port:\n  443\n  8000-8100\nApplies when\nenabled.\n\nChoose:\n  - Off: no updates,\n    none at all.\n  - <All> updates.\nThe end, `a <b>`.\n";
        assert_eq!(
            explain_markdown(src),
            "Each entry opens a port:\n\n```text\n443\n8000-8100\n```\n\nApplies when enabled.\n\n\
             Choose:\n\n* Off: no updates, none at all.\n* &lt;All> updates.\n\nThe end, `a <b>`.\n\n"
        );
    }

    #[test]
    fn escapes_markdown_outside_code_spans() {
        assert_eq!(inline(r"/etc/lgp/<uid>.sh, *x*, [y] a\b `<k>`"), r"/etc/lgp/&lt;uid>.sh, \*x\*, \[y\] a\\b `<k>`");
        assert_eq!(inline("- not a list, # not a heading"), r"\- not a list, # not a heading");
        assert_eq!(cell("a | b"), r"a \| b");
    }
}
