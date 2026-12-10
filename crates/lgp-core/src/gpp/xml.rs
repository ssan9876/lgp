//! A small XML reader for Group Policy Preferences files.
//!
//! GPMC writes plain XML: a declaration, elements with quoted attributes,
//! the five predefined entities and numeric character references. This reader
//! handles that, plus comments, processing instructions and CDATA, and refuses
//! a DOCTYPE (GPMC never writes one, and entity definitions are an attack
//! surface). Nesting is limited so a hostile file cannot exhaust the stack.

use super::GppError;

/// Deeper nesting than this is refused (GPMC files are a handful of levels deep).
const MAX_DEPTH: usize = 64;

/// One XML element: name, attributes in document order, child elements and text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Element {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Element>,
    /// The element's own character data (not its children's), entities decoded.
    pub text: String,
}

impl Element {
    /// The value of attribute `name` (exact, case-sensitive match like XML).
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    /// The first child element called `name`.
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.name == name)
    }

    /// Every child element called `name`, in document order.
    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }
}

/// Parses a complete document and returns its root element.
pub fn parse(text: &str) -> Result<Element, GppError> {
    let mut p = Reader { s: text, i: 0 };
    p.skip_misc()?;
    if !p.rest().starts_with('<') {
        return Err(p.err("no root element"));
    }
    let root = p.element(0)?;
    p.skip_misc()?;
    if p.i < p.s.len() {
        return Err(p.err("content after the root element"));
    }
    Ok(root)
}

struct Reader<'a> {
    s: &'a str,
    i: usize,
}

impl<'a> Reader<'a> {
    fn rest(&self) -> &'a str {
        &self.s[self.i..]
    }

    fn err(&self, msg: impl Into<String>) -> GppError {
        GppError::Xml { pos: self.i, msg: msg.into() }
    }

    fn skip_ws(&mut self) {
        let r = self.rest();
        self.i += r.len() - r.trim_start().len();
    }

    /// Skips past `end`, which must follow.
    fn skip_past(&mut self, end: &str, what: &str) -> Result<&'a str, GppError> {
        match self.rest().find(end) {
            Some(n) => {
                let body = &self.rest()[..n];
                self.i += n + end.len();
                Ok(body)
            }
            None => Err(self.err(format!("unterminated {what}"))),
        }
    }

    /// Whitespace, comments and processing instructions outside the root element.
    fn skip_misc(&mut self) -> Result<(), GppError> {
        loop {
            self.skip_ws();
            let r = self.rest();
            if r.starts_with("<?") {
                self.skip_past("?>", "processing instruction")?;
            } else if r.starts_with("<!--") {
                self.skip_past("-->", "comment")?;
            } else if r.starts_with("<!") {
                return Err(self.err("DOCTYPE and other declarations are not allowed"));
            } else {
                return Ok(());
            }
        }
    }

    fn name(&mut self) -> Result<String, GppError> {
        let r = self.rest();
        let n = r.find(|c: char| c.is_whitespace() || "/>=<\"'".contains(c)).unwrap_or(r.len());
        if n == 0 {
            return Err(self.err("expected a name"));
        }
        self.i += n;
        Ok(r[..n].to_owned())
    }

    fn expect(&mut self, s: &str) -> Result<(), GppError> {
        if self.rest().starts_with(s) {
            self.i += s.len();
            Ok(())
        } else {
            Err(self.err(format!("expected {s:?}")))
        }
    }

    fn element(&mut self, depth: usize) -> Result<Element, GppError> {
        if depth > MAX_DEPTH {
            return Err(self.err("elements nested too deeply"));
        }
        self.expect("<")?;
        let mut el = Element { name: self.name()?, ..Default::default() };
        loop {
            self.skip_ws();
            if self.rest().starts_with("/>") {
                self.i += 2;
                return Ok(el);
            }
            if self.rest().starts_with('>') {
                self.i += 1;
                break;
            }
            let key = self.name()?;
            self.skip_ws();
            self.expect("=")?;
            self.skip_ws();
            let quote = match self.rest().chars().next() {
                Some(q @ ('"' | '\'')) => q,
                _ => return Err(self.err(format!("attribute {key} has no quoted value"))),
            };
            self.i += 1;
            let raw = self.skip_past(&quote.to_string(), "attribute value")?;
            if raw.contains('<') {
                return Err(self.err(format!("'<' in the value of attribute {key}")));
            }
            let value = unescape(raw).map_err(|m| self.err(m))?;
            if el.attr(&key).is_some() {
                return Err(self.err(format!("duplicate attribute {key}")));
            }
            el.attrs.push((key, value));
        }
        loop {
            let r = self.rest();
            if r.is_empty() {
                return Err(self.err(format!("<{}> is not closed", el.name)));
            }
            if r.starts_with("</") {
                self.i += 2;
                let close = self.name()?;
                if close != el.name {
                    return Err(self.err(format!("</{close}> closes <{}>", el.name)));
                }
                self.skip_ws();
                self.expect(">")?;
                return Ok(el);
            } else if r.starts_with("<!--") {
                self.skip_past("-->", "comment")?;
            } else if r.starts_with("<![CDATA[") {
                self.i += "<![CDATA[".len();
                let data = self.skip_past("]]>", "CDATA section")?;
                el.text.push_str(data);
            } else if r.starts_with("<?") {
                self.skip_past("?>", "processing instruction")?;
            } else if r.starts_with("<!") {
                return Err(self.err("declarations are not allowed inside elements"));
            } else if r.starts_with('<') {
                let child = self.element(depth + 1)?;
                el.children.push(child);
            } else {
                let n = r.find('<').unwrap_or(r.len());
                let text = unescape(&r[..n]).map_err(|m| self.err(m))?;
                self.i += n;
                el.text.push_str(&text);
            }
        }
    }
}

fn unescape(s: &str) -> Result<String, String> {
    if !s.contains('&') {
        return Ok(s.to_owned());
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi = after.find(';').ok_or_else(|| "unterminated entity reference".to_owned())?;
        let ent = &after[..semi];
        let c = match ent {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = if let Some(hex) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(dec) = ent.strip_prefix('#') {
                    dec.parse().ok()
                } else {
                    return Err(format!("unknown entity &{ent};"));
                };
                code.and_then(char::from_u32).ok_or_else(|| format!("invalid character reference &{ent};"))?
            }
        };
        out.push(c);
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elements_attributes_text_and_entities() {
        let doc = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<!-- c --><a x=\"1 &amp; 2\" y='&lt;&#65;&#x42;&gt;'><b/><c>t &quot;q&quot;<![CDATA[<raw>]]></c><!-- inner --><b k=\"v\"></b></a>\r\n";
        let a = parse(doc).unwrap();
        assert_eq!(a.name, "a");
        assert_eq!(a.attr("x"), Some("1 & 2"));
        assert_eq!(a.attr("y"), Some("<AB>"));
        assert_eq!(a.attr("X"), None, "attribute names are case-sensitive");
        assert_eq!(a.children.len(), 3);
        assert_eq!(a.child("c").unwrap().text, "t \"q\"<raw>");
        assert_eq!(a.children_named("b").count(), 2);
        assert_eq!(a.children_named("b").nth(1).unwrap().attr("k"), Some("v"));
    }

    #[test]
    fn malformed_documents_are_errors() {
        for bad in [
            "",
            "text",
            "<a>",
            "<a></b>",
            "<a x=1/>",
            "<a x=\"1\" x=\"2\"/>",
            "<a>&bogus;</a>",
            "<a>&#xD800;</a>",
            "<a/><b/>",
            "<!DOCTYPE a [<!ENTITY e \"x\">]><a/>",
            "<a><!ENTITY e \"x\"></a>",
            "<a x=\"<\"/>",
        ] {
            assert!(parse(bad).is_err(), "{bad:?} parsed");
        }
        let deep = "<a>".repeat(100) + &"</a>".repeat(100);
        assert!(matches!(parse(&deep), Err(GppError::Xml { .. })));
    }
}
