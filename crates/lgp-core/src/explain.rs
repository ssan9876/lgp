//! The structure of a policy's explain text (`policies/linux.yaml`), read in one
//! place for the GPMC help (`admx.rs`) and docs/policies.md (`policydoc.rs`), so
//! the two cannot split it differently.

/// A piece of a paragraph.
#[derive(Debug, PartialEq, Eq)]
pub enum Block {
    /// Unindented lines, joined with spaces.
    Prose(String),
    /// Indented lines that start with "- ", without it; deeper-indented lines
    /// continue the item.
    Items(Vec<String>),
    /// Other indented lines, as written (a list of ports, say).
    Example(Vec<String>),
}

/// The paragraphs of `explain` (blank lines separate them), each as its blocks.
pub fn paragraphs(explain: &str) -> Vec<Vec<Block>> {
    explain.trim().split("\n\n").map(blocks).filter(|p| !p.is_empty()).collect()
}

fn blocks(paragraph: &str) -> Vec<Block> {
    let mut out: Vec<Block> = Vec::new();
    let mut item_indent = 0;
    for line in paragraph.lines().filter(|l| !l.trim().is_empty()) {
        let indent = line.len() - line.trim_start().len();
        let text = line.trim();
        match (out.last_mut(), text.strip_prefix("- ")) {
            (Some(Block::Prose(s)), _) if indent == 0 => {
                s.push(' ');
                s.push_str(text);
            }
            (_, _) if indent == 0 => out.push(Block::Prose(text.to_owned())),
            (last, Some(item)) => {
                item_indent = indent;
                match last {
                    Some(Block::Items(v)) => v.push(item.to_owned()),
                    _ => out.push(Block::Items(vec![item.to_owned()])),
                }
            }
            (Some(Block::Items(v)), None) if indent > item_indent => {
                if let Some(last) = v.last_mut() {
                    last.push(' ');
                    last.push_str(text);
                }
            }
            (Some(Block::Example(v)), None) => v.push(line.trim_end().to_owned()),
            (_, None) => out.push(Block::Example(vec![line.trim_end().to_owned()])),
        }
    }
    out
}
