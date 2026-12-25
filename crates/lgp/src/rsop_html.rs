//! `lgp result --html`: the saved RSOP as one self-contained HTML file, the
//! `gpresult /h` of lgp, for attaching to tickets.
//!
//! The report is built from the saved RSOP JSON only: nothing is refreshed and
//! nothing is read from AD, so it also works offline. It has no script, no
//! stylesheet link and no remote font or image, so it opens offline in any
//! browser and prints cleanly.
//!
//! Every string from an RSOP is untrusted (GPO names, setting values, user
//! names and error text come from the domain or from local files) and goes
//! into the markup through [`esc`] only.

use crate::cse::gpp::ItemOutcome;
use crate::cse::{CseResult, CseStatus};
use crate::rsop::{self, Rsop};
use crate::source::Principal;
use crate::sys::Sys;
use anyhow::Result;
use lgp_core::gpo::Scope;
use std::fmt::Write;
use std::path::Path;

/// Facts about the report itself, not about a refresh.
pub struct HostInfo {
    /// This computer's host name.
    pub computer: String,
    /// The lgp version that wrote the report.
    pub version: String,
    /// When the report was written.
    pub generated: String,
}

impl HostInfo {
    pub fn read(sys: &Sys) -> Result<Self> {
        let mut computer = String::new();
        for p in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
            computer = sys.read_string_opt(p)?.unwrap_or_default().trim().to_owned();
            if !computer.is_empty() {
                break;
            }
        }
        if computer.is_empty() {
            computer = "(unknown)".into();
        }
        Ok(HostInfo { computer, version: env!("CARGO_PKG_VERSION").into(), generated: chrono::Local::now().format("%Y-%m-%d %H:%M:%S %:z").to_string() })
    }
}

/// What the report has of the computer's result, decided once in [`collect`].
#[derive(Debug, PartialEq)]
pub enum Computer {
    /// It is the first of [`Collected::rsops`].
    Present,
    /// None is saved (only with `--user`, which does not require it).
    Missing,
    /// It is saved but could not be read (only with `--user`): the error, which
    /// [`Collected::unreadable`] also lists.
    Unreadable(String),
}

#[derive(Debug)]
pub struct Collected {
    pub computer: Computer,
    /// The computer's RSOP first when [`Computer::Present`], then the users'.
    pub rsops: Vec<Rsop>,
    /// The saved results the report could not read, each naming its file.
    pub unreadable: Vec<String>,
}

/// The computer's RSOP first, then `user`'s, or with `all_users` every saved
/// user RSOP by name. Only the result `lgp result` itself requires
/// ([`rsop::load_required`]) fails the report; with `user`, a missing or
/// unreadable computer result is left out and [`Collected::computer`] says
/// which (the report says so in its place). An unreadable one also goes to
/// [`Collected::unreadable`], as does a user result `all_users` cannot read:
/// the report is wanted most when something is broken.
pub fn collect(sys: &Sys, user: Option<&str>, all_users: bool) -> Result<Collected> {
    let required = rsop::load_required(sys, user)?;
    let mut out = Collected { computer: Computer::Present, rsops: Vec::new(), unreadable: Vec::new() };
    if user.is_some() {
        match rsop::load(sys, &rsop::key_for(&Principal::Machine)) {
            Ok(Some(computer)) => out.rsops.push(computer),
            Ok(None) => out.computer = Computer::Missing,
            Err(e) => {
                let e = format!("{e:#}");
                out.unreadable.push(e.clone());
                out.computer = Computer::Unreadable(e);
            }
        }
    }
    out.rsops.push(required);
    if all_users {
        let mut keys = rsop::keys(sys)?;
        keys.sort();
        let mut users = Vec::new();
        for key in keys.iter().filter(|k| *k != "machine") {
            match rsop::load(sys, key) {
                Ok(r) => users.extend(r),
                Err(e) => out.unreadable.push(format!("{e:#}")),
            }
        }
        users.sort_by_key(|r| r.principal.to_lowercase());
        out.rsops.extend(users);
    }
    Ok(out)
}

/// Writes the report to `out`, or to `stdout` when `out` is `-`; returns whether a
/// file was written. A user names `out` and root may run this, so the file goes
/// through [`crate::outfile::write`], which refuses a symlink, device or fifo there.
pub fn write_report(out: &Path, report: &str, stdout: &mut dyn std::io::Write) -> Result<bool> {
    if out.as_os_str() == "-" {
        stdout.write_all(report.as_bytes())?;
        stdout.flush()?;
        return Ok(false);
    }
    crate::outfile::write(out, report.as_bytes(), "lgp writes the report only to a new or regular file (use --html - for standard output)")?;
    Ok(true)
}

/// HTML-escapes text for element content and double- or single-quoted attributes.
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

/// The note in the computer section's place when its saved result could not be read.
const UNREADABLE_COMPUTER: &str = "This computer's saved result could not be read, so it is not in this report.";

/// The report on what [`collect`] found. When the computer's result is not
/// [`Computer::Present`], a note takes its section's place, so the report does
/// not read as if this computer had no policy at all: a missing result says
/// none is saved, an unreadable one says it could not be read and points at
/// its entry under Errors.
pub fn render_html(c: &Collected, host: &HostInfo) -> String {
    let Collected { computer, rsops, unreadable } = c;
    let no_computer = *computer != Computer::Present;
    let mut o = String::new();
    o.push_str(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n",
    );
    let _ = writeln!(o, "<meta name=\"generator\" content=\"lgp {}\">", esc(&host.version));
    let _ = writeln!(o, "<title>Group Policy results for {}</title>", esc(&host.computer));
    let _ = writeln!(o, "<style>\n{CSS}</style>\n</head>\n<body>");

    o.push_str("<header>\n<h1>Linux Group Policy results</h1>\n<dl class=\"facts\">\n");
    fact(&mut o, "Computer", &host.computer);
    fact(&mut o, "Report generated", &host.generated);
    fact(&mut o, "lgp version", &host.version);
    o.push_str("</dl>\n");
    if rsops.len() + usize::from(no_computer) > 1 {
        o.push_str("<nav><ul>\n");
        if no_computer {
            let _ = writeln!(o, "<li><a href=\"#no-computer\">{} {}</a></li>", rsop::scope_label(Scope::Machine), esc(&host.computer));
        }
        for (i, r) in rsops.iter().enumerate() {
            let _ = writeln!(o, "<li><a href=\"#rsop-{i}\">{} {}</a></li>", rsop::scope_label(r.scope), esc(&r.principal));
        }
        o.push_str("</ul></nav>\n");
    }
    if !unreadable.is_empty() {
        o.push_str("<h2 id=\"errors\">Errors</h2>\n<p class=\"hint\">These saved results could not be read and are not in this report.</p>\n");
        error_list(&mut o, unreadable);
    }
    o.push_str("</header>\n<main>\n");
    if no_computer {
        let _ = writeln!(
            o,
            "<section class=\"rsop\" id=\"no-computer\">\n<h2><span class=\"scope\">{}</span> {}</h2>",
            rsop::scope_label(Scope::Machine),
            esc(&host.computer)
        );
        match computer {
            Computer::Unreadable(e) => {
                let _ = writeln!(o, "<p class=\"note\">{UNREADABLE_COMPUTER} See <a href=\"#errors\">Errors</a>:</p>\n<p class=\"pre\">{}</p>", esc(e));
            }
            _ => {
                let _ = writeln!(o, "<p class=\"note\">{}</p>", esc(rsop::NOTHING_APPLIED));
            }
        }
        o.push_str("</section>\n");
    }
    for (i, r) in rsops.iter().enumerate() {
        section(&mut o, i, r);
    }
    o.push_str("</main>\n");
    let _ = writeln!(
        o,
        "<footer>Generated by lgp {} on {}, from the result each principal's last refresh saved. Nothing was refreshed to write this report.</footer>",
        esc(&host.version),
        esc(&host.generated)
    );
    o.push_str("</body>\n</html>\n");
    o
}

fn section(o: &mut String, i: usize, r: &Rsop) {
    let _ = writeln!(o, "<section class=\"rsop\" id=\"rsop-{i}\">");
    let _ = writeln!(o, "<h2><span class=\"scope\">{}</span> {}</h2>", rsop::scope_label(r.scope), esc(&r.principal));
    if r.dry_run {
        o.push_str("<p class=\"note\"><strong>Dry run:</strong> nothing was changed.</p>\n");
    }
    o.push_str("<dl class=\"facts\">\n");
    if let Some(dn) = &r.principal_dn {
        fact(o, "Distinguished name", dn);
    }
    fact(o, "Last refresh", &r.time);
    let _ = writeln!(o, "<dt>Connection</dt><dd>{}</dd>", if r.online { "Online" } else { "<span class=\"offline\">Offline</span>" });
    fact(o, "Policy source", &rsop::refresh_source(r));
    fact(o, "Domain controller", r.dc.as_deref().unwrap_or("(none)"));
    fact(o, "Site", r.site.as_deref().unwrap_or("(unknown)"));
    if let Some(link) = rsop::link_label(r) {
        fact(o, "Link to DC", &link);
    }
    if let Some(m) = r.native.loopback_mode {
        fact(o, "Loopback processing", rsop::loopback_label(m));
    }
    if let Some(when) = rsop::user_refresh_label(&r.native) {
        fact(o, "User policy refresh", &when);
    }
    if let Some(watch) = rsop::change_watch_label(r) {
        fact(o, "Change watch", &watch);
    }
    o.push_str("</dl>\n");
    applied(o, r);
    denied(o, r);
    extensions(o, &r.extensions);
    settings(o, r);
    errors(o, &r.errors);
    o.push_str("</section>\n");
}

fn applied(o: &mut String, r: &Rsop) {
    o.push_str("<h3>Applied Group Policy Objects</h3>\n<p class=\"hint\">In order of application: later ones win.</p>\n");
    if r.applied.is_empty() {
        none(o);
        return;
    }
    o.push_str("<table>\n<thead><tr><th>#</th><th>GPO</th><th>Linked to</th><th>Enforced</th></tr></thead>\n<tbody>\n");
    for (n, a) in r.applied.iter().enumerate() {
        let _ = writeln!(o, "<tr><td>{}</td>{}{}<td>{}</td></tr>", n + 1, td(&a.name), td(&a.som), if a.enforced { "<strong>Enforced</strong>" } else { "No" });
    }
    o.push_str("</tbody>\n</table>\n");
}

fn denied(o: &mut String, r: &Rsop) {
    o.push_str("<h3>Group Policy Objects that were not applied</h3>\n");
    if r.denied.is_empty() {
        none(o);
        return;
    }
    o.push_str("<table>\n<thead><tr><th>GPO</th><th>Linked to</th><th>Reason</th></tr></thead>\n<tbody>\n");
    for d in &r.denied {
        let _ = writeln!(o, "<tr>{}{}{}</tr>", td(&d.name), td(&d.som), td(&d.reason.to_string()));
    }
    o.push_str("</tbody>\n</table>\n");
}

/// The class a status word is marked with; the word itself is always shown too,
/// so the mark does not rest on colour alone.
fn status_class(x: &CseResult) -> &'static str {
    match x.status {
        CseStatus::Ok if !x.warnings.is_empty() => "warn",
        CseStatus::Ok => "ok",
        CseStatus::NotApplicable => "na",
        CseStatus::Error => "error",
    }
}

fn status(x: &CseResult) -> String {
    format!("<span class=\"status status-{}\">{}</span>", status_class(x), esc(rsop::status_label(x)))
}

fn extensions(o: &mut String, xs: &[CseResult]) {
    o.push_str("<h3>Client-side extensions</h3>\n");
    if xs.is_empty() {
        none(o);
        return;
    }
    o.push_str("<table>\n<thead><tr><th>Status</th><th>Extension</th><th>Summary</th></tr></thead>\n<tbody>\n");
    for x in xs {
        let _ = writeln!(o, "<tr class=\"cse-{}\"><td>{}</td>{}{}</tr>", status_class(x), status(x), td(&x.name), td(&rsop::cse_summary(x)));
    }
    o.push_str("</tbody>\n</table>\n");
    for x in xs.iter().filter(|x| x.detail.is_some() || !x.changes.is_empty() || !x.items.is_empty() || !x.warnings.is_empty()) {
        extension(o, x);
    }
}

fn extension(o: &mut String, x: &CseResult) {
    let _ = writeln!(o, "<article class=\"cse cse-{}\">\n<h4>{} {}</h4>", status_class(x), status(x), esc(&x.name));
    if let Some(d) = &x.detail {
        let _ = writeln!(o, "<p class=\"pre\">{}</p>", esc(d));
    }
    if !x.changes.is_empty() {
        o.push_str("<p class=\"label\">Changes</p>\n<ul class=\"changes\">\n");
        for c in &x.changes {
            let _ = writeln!(o, "<li>{}</li>", esc(c));
        }
        o.push_str("</ul>\n");
    }
    if !x.items.is_empty() {
        o.push_str("<table class=\"items\">\n<thead><tr><th>Outcome</th><th>Type</th><th>Item</th><th>GPO</th><th>Detail</th></tr></thead>\n<tbody>\n");
        for i in &x.items {
            let class = if i.outcome == ItemOutcome::Failed { " class=\"item-failed\"" } else { "" };
            let _ =
                writeln!(o, "<tr{class}>{}{}{}{}{}</tr>", td(i.outcome.label()), td(&i.kind), td(&i.name), td(&i.gpo), td(i.detail.as_deref().unwrap_or("")));
        }
        o.push_str("</tbody>\n</table>\n");
    }
    if !x.warnings.is_empty() {
        o.push_str("<ul class=\"warnings\">\n");
        for w in &x.warnings {
            let _ = writeln!(o, "<li><span class=\"status status-warn\">Warning</span> <span class=\"pre\">{}</span></li>", esc(w));
        }
        o.push_str("</ul>\n");
    }
    o.push_str("</article>\n");
}

fn settings(o: &mut String, r: &Rsop) {
    o.push_str("<h3>Policy settings</h3>\n");
    if r.settings.is_empty() {
        o.push_str("<p class=\"none\">No Linux policies configured.</p>\n");
        return;
    }
    let _ = writeln!(
        o,
        "<table>\n<thead><tr><th>Category</th><th>Policy</th><th>State</th><th>Values</th><th>{}</th></tr></thead>\n<tbody>",
        esc(rsop::WINNING_GPO)
    );
    for s in &r.settings {
        let mut values = String::new();
        if !s.values.is_empty() {
            values.push_str("<ul class=\"values\">");
            for (label, value) in &s.values {
                let _ = write!(values, "<li>{}: <span class=\"pre\">{}</span></li>", esc(label), esc(value));
            }
            values.push_str("</ul>");
        }
        let _ = writeln!(o, "<tr>{}{}{}<td>{values}</td>{}</tr>", td(&s.category), td(&s.name), td(rsop::state_label(s.state)), td(&s.winning_gpo));
    }
    o.push_str("</tbody>\n</table>\n");
}

fn errors(o: &mut String, errors: &[String]) {
    if errors.is_empty() {
        return;
    }
    o.push_str("<h3>Errors</h3>\n");
    error_list(o, errors);
}

fn error_list(o: &mut String, errors: &[String]) {
    o.push_str("<ul class=\"errors\">\n");
    for e in errors {
        let _ = writeln!(o, "<li><span class=\"status status-error\">Error</span> <span class=\"pre\">{}</span></li>", esc(e));
    }
    o.push_str("</ul>\n");
}

fn fact(o: &mut String, name: &str, value: &str) {
    let _ = writeln!(o, "<dt>{}</dt><dd>{}</dd>", esc(name), esc(value));
}

fn td(text: &str) -> String {
    format!("<td>{}</td>", esc(text))
}

fn none(o: &mut String) {
    o.push_str("<p class=\"none\">(none)</p>\n");
}

/// Inline, so the file stands alone. Status marks pair a colour with a word and
/// a border, so they survive greyscale printing.
const CSS: &str = r#":root { --ink: #1d232a; --muted: #5b6670; --line: #d3d9df; --head: #eef1f4; --ok: #1d6b3a; --warn: #8a5300; --error: #a4161a; }
* { box-sizing: border-box; }
body { margin: 0; color: var(--ink); background: #fff; font: 14px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; }
header, main, footer { max-width: 75rem; margin: 0 auto; padding: 0 1.5rem; }
header { padding-top: 1.5rem; padding-bottom: .5rem; border-bottom: 2px solid var(--ink); }
h1 { font-size: 1.5rem; margin: 0 0 .75rem; }
h2 { font-size: 1.25rem; margin: 2.25rem 0 .5rem; padding-bottom: .3rem; border-bottom: 1px solid var(--line); }
h2 .scope { color: var(--muted); font-size: .8em; letter-spacing: .06em; margin-right: .35rem; }
h3 { font-size: 1.05rem; margin: 1.75rem 0 .5rem; }
h4 { font-size: .95rem; margin: 0 0 .4rem; }
dl.facts { display: grid; grid-template-columns: max-content 1fr; gap: .2rem 1.5rem; margin: .5rem 0 1rem; }
dt { color: var(--muted); }
dd { margin: 0; overflow-wrap: anywhere; }
nav ul { list-style: none; padding: 0; margin: .25rem 0 .5rem; display: flex; flex-wrap: wrap; gap: .25rem 1.25rem; }
nav a { color: inherit; }
table { border-collapse: collapse; width: 100%; margin: .25rem 0 1rem; }
th, td { text-align: left; vertical-align: top; padding: .35rem .6rem; border: 1px solid var(--line); overflow-wrap: anywhere; }
thead th { background: var(--head); font-weight: 600; }
tr { break-inside: avoid; }
ul { margin: .25rem 0 .75rem; padding-left: 1.25rem; }
ul.values, ul.warnings, ul.errors { list-style: none; padding-left: 0; }
ul.values { margin: 0; }
ul.warnings li, ul.errors li { margin: .3rem 0; }
.pre { white-space: pre-wrap; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .85rem; }
p.pre { margin: 0 0 .5rem; }
.hint, .none, .label { color: var(--muted); margin: 0 0 .4rem; }
.none { font-style: italic; }
.status { display: inline-block; min-width: 3.4em; padding: 0 .4rem; border: 1px solid currentColor; border-radius: 3px; font-size: .78rem; font-weight: 700; letter-spacing: .03em; text-align: center; }
.status-ok { color: var(--ok); }
.status-warn { color: var(--warn); }
.status-error { color: var(--error); border-width: 2px; }
.status-na { color: var(--muted); }
tr.cse-warn td { background: #fdf6e7; }
tr.cse-error td, tr.item-failed td { background: #fcefef; }
tr.item-failed td:first-child { color: var(--error); font-weight: 700; }
article.cse { border-left: 4px solid var(--line); padding: .15rem 0 .15rem .9rem; margin: 0 0 1.1rem; break-inside: avoid; }
article.cse-warn { border-left-color: var(--warn); }
article.cse-error { border-left: 4px double var(--error); }
.note { padding: .5rem .75rem; border: 1px solid var(--warn); background: #fdf6e7; }
.offline { color: var(--warn); font-weight: 600; }
footer { color: var(--muted); font-size: .85rem; padding-top: 1rem; padding-bottom: 1.5rem; margin-top: 2.5rem; border-top: 1px solid var(--line); }
@media print {
  body { font-size: 10pt; }
  header, main, footer { max-width: none; padding-left: 0; padding-right: 0; }
  nav { display: none; }
  section.rsop + section.rsop { break-before: page; }
  h2, h3, h4 { break-after: avoid; }
}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::gpp::ItemResult;
    use crate::sys::testing;
    use lgp_core::defs::{PolicyState, PolicySummary};
    use lgp_core::resolve::{AppliedGpo, DeniedGpo, DenyReason};

    fn host() -> HostInfo {
        HostInfo { computer: "linux01.corp.example.com".into(), version: "9.8.7-test".into(), generated: "2026-12-10 09:30:00 +01:00".into() }
    }

    /// An RSOP with only its required fields: built from JSON so that a field
    /// added later with a serde default does not break the fixture.
    fn bare(scope: &str, principal: &str) -> Rsop {
        serde_json::from_value(serde_json::json!({
            "scope": scope, "principal": principal, "principal_dn": null, "time": "2026-12-10 09:00:00 +01:00",
            "online": true, "dc": null, "site": null, "applied": [], "denied": [], "extensions": [], "settings": [],
        }))
        .unwrap()
    }

    /// What [`collect`] returns when the computer's result is saved: it comes first.
    fn present(rsops: Vec<Rsop>) -> Collected {
        Collected { computer: Computer::Present, rsops, unreadable: vec![] }
    }

    fn cse(name: &str, status: CseStatus) -> CseResult {
        CseResult { id: name.to_lowercase(), name: name.into(), status, changes: vec![], warnings: vec![], detail: None, items: vec![] }
    }

    /// A computer RSOP using every field the report shows.
    fn fixture() -> Rsop {
        let mut r = bare("machine", "LINUX01$");
        r.principal_dn = Some("CN=LINUX01,OU=Linux,DC=corp,DC=example,DC=com".into());
        r.dc = Some("dc1.corp.example.com".into());
        r.site = Some("Default-First-Site-Name".into());
        r.dry_run = true;
        r.applied = vec![
            AppliedGpo { guid: "Local".into(), name: "Local Group Policy".into(), som: "Local".into(), enforced: false, version: 0 },
            AppliedGpo { guid: "{1}".into(), name: "Linux Base".into(), som: "OU=Linux,DC=corp,DC=example,DC=com".into(), enforced: false, version: 3 },
            AppliedGpo { guid: "{2}".into(), name: "Domain MOTD".into(), som: "DC=corp,DC=example,DC=com".into(), enforced: true, version: 1 },
        ];
        r.denied = vec![DeniedGpo {
            guid: "{3}".into(),
            name: "Windows Only".into(),
            som: "DC=corp,DC=example,DC=com".into(),
            reason: DenyReason::WmiFilter("namespace root\\cimv2".into()),
        }];
        let mut ssh = cse("SSH server", CseStatus::Ok);
        ssh.changes = vec!["wrote /etc/ssh/sshd_config.d/50-lgp.conf".into(), "reloaded sshd".into()];
        let mut sudo = cse("Privileges (sudo)", CseStatus::Ok);
        sudo.warnings = vec!["refused group Linux Admins: not found".into()];
        let mut pkg = cse("Packages", CseStatus::Error);
        pkg.detail = Some("apt-get install failed\nE: Unable to locate package acme-agent".into());
        let mut users = cse("Local Users and Groups", CseStatus::Ok);
        users.items = vec![
            ItemResult { gpo: "Linux Base".into(), kind: "Local user".into(), name: "svc-backup".into(), outcome: ItemOutcome::Applied, detail: None },
            ItemResult {
                gpo: "Linux Base".into(),
                kind: "Local group".into(),
                name: "operators".into(),
                outcome: ItemOutcome::Failed,
                detail: Some("groupadd exited 9".into()),
            },
        ];
        r.extensions = vec![ssh, sudo, pkg, users, cse("Firewall (nftables)", CseStatus::NotApplicable)];
        r.settings = vec![PolicySummary {
            id: "motd".into(),
            category: "Linux > Messages and Banners".into(),
            name: "Message of the day".into(),
            state: PolicyState::Enabled,
            values: vec![("Message".into(), "Authorized use only".into())],
            values_by_name: Default::default(),
            winning_gpo: "Domain MOTD".into(),
        }];
        r.native.loopback_mode = Some(2);
        r.native.user_refresh_minutes = Some(30);
        r.native.user_refresh_offset_minutes = Some(5);
        r.errors = vec!["cannot read GPO {9}\nsmbclient: NT_STATUS_ACCESS_DENIED".into()];
        r
    }

    #[test]
    fn escapes_markup_and_quotes() {
        assert_eq!(esc(r#"<a href="x">Tom & 'Jerry'</a>"#), "&lt;a href=&quot;x&quot;&gt;Tom &amp; &#39;Jerry&#39;&lt;/a&gt;");
        assert_eq!(esc("plain text, ünïcode"), "plain text, ünïcode");
    }

    #[test]
    fn report_holds_every_block_and_nothing_external() {
        let html = render_html(&present(vec![fixture()]), &host());
        for want in [
            "<!DOCTYPE html>",
            "linux01.corp.example.com",
            "LINUX01$",
            "CN=LINUX01,OU=Linux,DC=corp,DC=example,DC=com",
            "2026-12-10 09:00:00 +01:00",
            "<dt>Connection</dt><dd>Online</dd>",
            "from dc1.corp.example.com",
            "Default-First-Site-Name",
            "<strong>Dry run:</strong> nothing was changed.",
            // applied GPOs in order, with SOM and Enforced
            "<tr><td>1</td><td>Local Group Policy</td><td>Local</td><td>No</td></tr>",
            "<tr><td>2</td><td>Linux Base</td><td>OU=Linux,DC=corp,DC=example,DC=com</td><td>No</td></tr>",
            "<tr><td>3</td><td>Domain MOTD</td><td>DC=corp,DC=example,DC=com</td><td><strong>Enforced</strong></td></tr>",
            // denied with the reason
            "<td>Windows Only</td><td>DC=corp,DC=example,DC=com</td><td>Denied (WMI Filter): namespace root\\cimv2</td>",
            // extensions: status, changes, items, warnings
            "<li>wrote /etc/ssh/sshd_config.d/50-lgp.conf</li>",
            "<li>reloaded sshd</li>",
            "<td>2 changes</td>",
            "refused group Linux Admins: not found",
            "apt-get install failed\nE: Unable to locate package acme-agent",
            "<td>applied</td><td>Local user</td><td>svc-backup</td><td>Linux Base</td><td></td>",
            "<tr class=\"item-failed\"><td>FAILED</td><td>Local group</td><td>operators</td><td>Linux Base</td><td>groupadd exited 9</td></tr>",
            "<span class=\"status status-na\">N/A</span>",
            // settings with state, values and winning GPO
            "<th>Winning GPO</th>",
            "<td>Linux &gt; Messages and Banners</td><td>Message of the day</td><td>Enabled</td><td><ul class=\"values\"><li>Message: <span class=\"pre\">Authorized use only</span></li></ul></td><td>Domain MOTD</td>",
            // native settings
            "<dt>Loopback processing</dt><dd>Replace</dd>",
            "<dt>User policy refresh</dt><dd>at logon, then every 30 minutes (plus up to 5)</dd>",
            // errors
            "cannot read GPO {9}\nsmbclient: NT_STATUS_ACCESS_DENIED",
        ] {
            assert!(html.contains(want), "missing {want:?} in\n{html}");
        }
        let lower = html.to_lowercase();
        for banned in ["<script", "<link", "src=", "href=\"http", "href='http", "url(", "@import"] {
            assert!(!lower.contains(banned), "found {banned:?}");
        }
        assert!(html.ends_with("</html>\n"));
    }

    /// REV-result-value-names-1 AC5 (issue #172): an enum value the policy does
    /// not define shows as stored in the HTML report and in `lgp result -v`,
    /// both built from the summaries a refresh saves.
    #[test]
    fn enum_stored_ac5_reports_show_an_unknown_enum_value_as_stored() {
        use lgp_core::defs::{Definitions, Settings};
        use lgp_core::gpo::Scope;
        use lgp_core::registry::{PolicyRegistry, Source};
        use lgp_core::regpol::{PolEntry, RegValue};
        let d = Definitions::builtin();
        let key = d.policy_key(d.policy("SelinuxMode").unwrap());
        let mut reg = PolicyRegistry::new();
        reg.apply(
            &[PolEntry::new(&key, "SelinuxMode", &RegValue::Dword(1)), PolEntry::new(&key, "SelinuxMode_Mode", &RegValue::String("disabled".into()))],
            &Source::new("{1}", "Linux Base"),
        );
        let mut r = fixture();
        r.settings = Settings::new(d, &reg).summaries(Scope::Machine);
        let html = render_html(&present(vec![r.clone()]), &host());
        assert!(html.contains("<li>SELinux mode: <span class=\"pre\">disabled</span></li>"), "{html}");
        let text = crate::rsop::render(&r, true);
        assert!(text.contains("\n      SELinux mode: disabled\n"), "{text}");
        assert!(!html.contains("enforcing") && !text.contains("enforcing"), "the default item is not shown");
    }

    #[test]
    fn offline_and_empty_results_say_so() {
        let mut r = bare("machine", "local");
        r.online = false;
        let html = render_html(&present(vec![r]), &host());
        assert!(html.contains("<span class=\"offline\">Offline</span>"));
        assert!(html.contains("OFFLINE: local policy only"));
        assert!(html.contains("<dt>Domain controller</dt><dd>(none)</dd>"));
        assert!(html.contains("<p class=\"none\">(none)</p>"));
        assert!(html.contains("No Linux policies configured."));
        assert!(!html.contains("Dry run") && !html.contains("<h3>Errors</h3>") && !html.contains("<nav>"));
    }

    #[test]
    fn every_rsop_string_is_escaped() {
        const HOSTILE: &str = r#"<script>alert(1)</script>&"'"#;
        // Each field gets the hostile text plus its own tag, so a missed field shows by name.
        let h = |field: &str| format!("{HOSTILE}{field}");
        let mut r = fixture();
        r.principal = h("principal");
        r.principal_dn = Some(h("dn"));
        r.time = h("time");
        r.dc = Some(h("dc"));
        r.site = Some(h("site"));
        r.applied[1].name = h("applied-name");
        r.applied[1].som = h("applied-som");
        r.denied[0].name = h("denied-name");
        r.denied[0].som = h("denied-som");
        r.denied[0].reason = DenyReason::WmiFilter(h("denied-reason"));
        r.extensions[0].name = h("cse-name");
        r.extensions[0].changes = vec![h("change")];
        r.extensions[1].warnings = vec![h("warning")];
        r.extensions[2].detail = Some(h("detail"));
        let item = &mut r.extensions[3].items[1];
        (item.gpo, item.kind, item.name, item.detail) = (h("item-gpo"), h("item-kind"), h("item-name"), Some(h("item-detail")));
        let s = &mut r.settings[0];
        (s.category, s.name, s.winning_gpo) = (h("category"), h("policy-name"), h("winning-gpo"));
        s.values = vec![(h("value-label"), h("setting-value"))];
        r.errors = vec![h("error")];
        let mut user = bare("user", &h("username"));
        user.applied = vec![AppliedGpo { guid: "{4}".into(), name: h("user-gpo"), som: "OU=Staff".into(), enforced: false, version: 1 }];
        let host = HostInfo { computer: h("computer"), version: h("version"), generated: h("generated") };

        let html = render_html(&Collected { computer: Computer::Present, rsops: vec![r, user], unreadable: vec![h("unreadable")] }, &host);
        assert!(!html.contains("<script"), "raw markup leaked:\n{html}");
        assert!(!html.contains(r#"&""#) && !html.contains("&'"));
        for field in [
            "principal",
            "dn",
            "time",
            "dc",
            "site",
            "applied-name",
            "applied-som",
            "denied-name",
            "denied-som",
            "denied-reason",
            "cse-name",
            "change",
            "warning",
            "detail",
            "item-gpo",
            "item-kind",
            "item-name",
            "item-detail",
            "category",
            "policy-name",
            "winning-gpo",
            "value-label",
            "setting-value",
            "error",
            "username",
            "user-gpo",
            "computer",
            "version",
            "generated",
            "unreadable",
        ] {
            let escaped = format!("&lt;script&gt;alert(1)&lt;/script&gt;&amp;&quot;&#39;{field}");
            assert!(html.contains(&escaped), "{field} is missing or not escaped");
        }
    }

    #[test]
    fn states_version_time_and_marks_errors_and_warnings_with_class_and_word() {
        let html = render_html(&present(vec![fixture()]), &host());
        assert!(html.contains("<meta name=\"generator\" content=\"lgp 9.8.7-test\">"));
        assert!(html.contains("<dt>lgp version</dt><dd>9.8.7-test</dd>"));
        assert!(html.contains("<dt>Report generated</dt><dd>2026-12-10 09:30:00 +01:00</dd>"));
        assert!(html.contains("Generated by lgp 9.8.7-test on 2026-12-10 09:30:00 +01:00"));
        assert!(html.contains("<tr class=\"cse-error\"><td><span class=\"status status-error\">ERROR</span></td><td>Packages</td>"));
        assert!(html.contains("<tr class=\"cse-warn\"><td><span class=\"status status-warn\">WARN</span></td><td>Privileges (sudo)</td>"));
        assert!(html.contains("<tr class=\"cse-ok\"><td><span class=\"status status-ok\">OK</span></td><td>SSH server</td>"));
        assert!(html.contains("<article class=\"cse cse-error\">"));
        assert!(html.contains("<li><span class=\"status status-warn\">Warning</span> <span class=\"pre\">refused group Linux Admins"));
        assert!(html.contains("<li><span class=\"status status-error\">Error</span> <span class=\"pre\">cannot read GPO"));
    }

    #[test]
    fn sections_follow_the_rsops_with_a_contents_list() {
        let html = render_html(&present(vec![fixture(), bare("user", "jdoe")]), &host());
        assert!(html.contains("<li><a href=\"#rsop-0\">COMPUTER LINUX01$</a></li>"));
        assert!(html.contains("<li><a href=\"#rsop-1\">USER jdoe</a></li>"));
        let computer = html.find("<section class=\"rsop\" id=\"rsop-0\">").unwrap();
        let user = html.find("<section class=\"rsop\" id=\"rsop-1\">").unwrap();
        assert!(computer < user);
        assert!(html.contains("<h2><span class=\"scope\">USER</span> jdoe</h2>"));
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }

    #[test]
    fn dash_writes_the_report_to_stdout_and_no_file() {
        let mut stdout = Vec::new();
        assert!(!write_report(Path::new("-"), "<p>report</p>\n", &mut stdout).unwrap());
        assert_eq!(stdout, b"<p>report</p>\n");
        assert!(std::fs::symlink_metadata("-").is_err(), "a file named - was created");
    }

    #[test]
    fn a_new_file_is_written_and_a_regular_file_replaced_whole() {
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("report.html");
        let mut stdout = Vec::new();
        assert!(write_report(&out, "<p>a longer first report</p>", &mut stdout).unwrap());
        assert!(stdout.is_empty());
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "<p>a longer first report</p>");
        let first = std::fs::metadata(&out).unwrap();

        // A shorter report replaces the old one whole, by rename (a new inode), and no temp file is left.
        assert!(write_report(&out, "<p>short</p>", &mut stdout).unwrap());
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "<p>short</p>");
        assert_ne!(std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&out).unwrap()), std::os::unix::fs::MetadataExt::ino(&first));
        assert_eq!(entries(d.path()), ["report.html"]);
    }

    /// Refuses the target, names what it is and `--html -`, and leaves it and its directory as they were.
    fn assert_refused(d: &Path, out: &Path, what: &str) {
        let before = entries(d);
        let err = format!("{:#}", write_report(out, "<p>report</p>", &mut Vec::new()).unwrap_err());
        assert!(err.contains(&format!("{} is {what}, not a regular file", out.display())), "{err}");
        assert!(err.contains("--html -"), "{err}");
        assert_eq!(entries(d), before);
    }

    #[test]
    fn a_symlink_at_the_target_is_refused_and_kept() {
        let d = tempfile::tempdir().unwrap();
        let other = d.path().join("other.txt");
        std::fs::write(&other, "keep me").unwrap();
        let out = d.path().join("report.html");
        std::os::unix::fs::symlink(&other, &out).unwrap();
        assert_refused(d.path(), &out, "a symlink");
        assert!(std::fs::symlink_metadata(&out).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_link(&out).unwrap(), other);
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "keep me");

        // A dangling symlink too: it is not created through.
        let gone = d.path().join("gone.html");
        let dangling = d.path().join("dangling.html");
        std::os::unix::fs::symlink(&gone, &dangling).unwrap();
        assert_refused(d.path(), &dangling, "a symlink");
        assert!(std::fs::symlink_metadata(&gone).is_err());
    }

    #[test]
    fn a_directory_at_the_target_is_refused_and_kept() {
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("report.html");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join("keep"), "x").unwrap();
        assert_refused(d.path(), &out, "a directory");
        assert_eq!(entries(&out), ["keep"]);
        assert_eq!(std::fs::read_to_string(out.join("keep")).unwrap(), "x");
    }

    #[test]
    fn a_socket_or_fifo_at_the_target_is_refused_and_kept() {
        use std::os::unix::fs::FileTypeExt;
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("report.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert_refused(d.path(), &sock, "a socket");
        assert!(std::fs::symlink_metadata(&sock).unwrap().file_type().is_socket());

        let fifo = d.path().join("report.fifo");
        let c = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(fifo.as_os_str())).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert_refused(d.path(), &fifo, "a fifo");
        assert!(std::fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
    }

    #[test]
    fn a_device_at_the_target_is_refused_and_kept() {
        use std::os::unix::fs::FileTypeExt;
        let null = Path::new("/dev/null");
        assert!(std::fs::symlink_metadata(null).unwrap().file_type().is_char_device());
        let err = format!("{:#}", write_report(null, "<p>report</p>", &mut Vec::new()).unwrap_err());
        assert!(err.contains("/dev/null is a device, not a regular file"), "{err}");
        assert!(std::fs::symlink_metadata(null).unwrap().file_type().is_char_device());
    }

    /// The text report takes its labels from the helpers the HTML report shares.
    #[test]
    fn text_report_keeps_its_labels() {
        let text = rsop::render(&fixture(), true);
        for want in [
            "Linux Group Policy results for COMPUTER LINUX01$\n(dry run: nothing was changed)\n",
            "  Last refresh:        2026-12-10 09:00:00 +01:00  (from dc1.corp.example.com)\n",
            "  Loopback processing: Replace\n",
            "  User policy refresh: at logon, then every 30 minutes (plus up to 5)\n",
            "  OK     SSH server                    2 changes\n",
            "  WARN   Privileges (sudo)             \n",
            "  ERROR  Packages                      apt-get install failed\n",
            "  N/A    Firewall (nftables)           \n",
            "  Linux > Messages and Banners > Message of the day: Enabled    [Winning GPO: Domain MOTD]\n",
        ] {
            assert!(text.contains(want), "missing {want:?} in\n{text}");
        }
        let mut offline = bare("machine", "local");
        offline.online = false;
        offline.native.user_refresh_disabled = true;
        let text = rsop::render(&offline, false);
        assert!(text.contains("(OFFLINE: local policy only)") && text.contains("  User policy refresh: at logon only\n"));
    }

    /// The link to the DC and the change watch: the HTML header says what the text one does.
    #[test]
    fn link_and_change_watch_as_in_the_text_report() {
        let mut r = fixture();
        r.link = Some(crate::link::LinkInfo { kbps: Some(400), slow: true, threshold_kbps: 500, device: Some("wlan0".into()) });
        r.native.change_watch_minutes = Some(1);
        let text = rsop::render(&r, false);
        let html = render_html(&present(vec![r]), &host());
        assert!(html.contains("<dt>Link to DC</dt><dd>400 kbps via wlan0 (SLOW: 400 kbps &lt; 500 kbps)</dd>"), "{html}");
        assert!(text.contains("  Link to DC:          400 kbps via wlan0 (SLOW: 400 kbps < 500 kbps)\n"), "{text}");
        assert!(html.contains("<dt>Change watch</dt><dd>every minute</dd>") && text.contains("  Change watch:        every minute\n"));

        let mut offline = bare("machine", "local");
        offline.online = false;
        offline.native.change_watch_disabled = true;
        let html = render_html(&present(vec![offline]), &host());
        assert!(html.contains("<dt>Link to DC</dt><dd>unknown (offline)</dd>") && html.contains("<dt>Change watch</dt><dd>off</dd>"), "{html}");

        // Never measured (saved before lgp measured links), and a user's result: neither line.
        let html = render_html(&present(vec![bare("machine", "LINUX01$"), bare("user", "jdoe")]), &host());
        assert!(!html.contains("Link to DC"), "{html}");
        assert_eq!(html.matches("<dt>Change watch</dt><dd>every 5 minutes</dd>").count(), 1, "{html}");
    }

    #[test]
    fn collect_needs_the_computer_result_and_names_a_user_without_one() {
        let (_d, sys, _fake) = testing::sys();
        let err = collect(&sys, None, false).unwrap_err();
        assert_eq!(err.to_string(), rsop::NOTHING_APPLIED);

        rsop::save(&sys, "machine", &fixture()).unwrap();
        assert_eq!(collect(&sys, None, false).unwrap().rsops.len(), 1);
        let err = format!("{:#}", collect(&sys, Some("jdoe"), false).unwrap_err());
        assert!(err.contains("no policy result is saved for user jdoe"), "{err}");
    }

    /// With `--user`, only the user's result is required, as in the text report.
    #[test]
    fn collect_for_a_user_does_without_the_computer_result() {
        let (_d, sys, _fake) = testing::sys();
        rsop::save(&sys, "user-jdoe", &bare("user", "jdoe")).unwrap();
        let c = collect(&sys, Some("jdoe"), false).unwrap();
        assert_eq!(c.computer, Computer::Missing);
        assert_eq!(c.rsops.iter().map(|r| r.principal.as_str()).collect::<Vec<_>>(), ["jdoe"]);
        assert!(c.unreadable.is_empty());
        // --all-users is about the computer, so it still needs the computer's result.
        assert_eq!(collect(&sys, None, true).unwrap_err().to_string(), rsop::NOTHING_APPLIED);

        let machine = format!("{}/rsop/machine.json", crate::state_paths::STATE_DIR);
        sys.write_file(&machine, b"{", 0o644).unwrap();
        let c = collect(&sys, Some("jdoe"), false).unwrap();
        assert_eq!(c.rsops.len(), 1);
        assert!(c.unreadable.len() == 1 && c.unreadable[0].contains(&machine), "{:?}", c.unreadable);
        assert_eq!(c.computer, Computer::Unreadable(c.unreadable[0].clone()));
    }

    /// The computer section of a `--user` report, from the saved files through
    /// [`collect`] to [`render_html`]: missing, unreadable and present.
    #[test]
    fn a_user_report_says_why_the_computer_result_is_not_in_it() {
        let (_d, sys, _fake) = testing::sys();
        rsop::save(&sys, "user-jdoe", &bare("user", "jdoe")).unwrap();
        let report = || render_html(&collect(&sys, Some("jdoe"), false).unwrap(), &host());
        let heading = "<section class=\"rsop\" id=\"no-computer\">\n<h2><span class=\"scope\">COMPUTER</span> linux01.corp.example.com</h2>\n";
        let nothing_applied = format!("<p class=\"note\">{}</p>", esc(rsop::NOTHING_APPLIED));

        // Missing: none saved, and the note says so.
        let html = report();
        let note = html.find(heading).expect("the note's section");
        assert!(html[note..].starts_with(&format!("{heading}{nothing_applied}\n</section>\n")), "{html}");
        assert!(note < html.find("<section class=\"rsop\" id=\"rsop-0\">").unwrap());
        assert!(html.contains("<li><a href=\"#no-computer\">COMPUTER linux01.corp.example.com</a></li>"), "{html}");
        assert!(!html.contains("<h2 id=\"errors\">") && !html.contains(UNREADABLE_COMPUTER), "{html}");

        // Unreadable: listed under Errors, and the section says it could not be read and points there.
        let machine = format!("{}/rsop/machine.json", crate::state_paths::STATE_DIR);
        sys.write_file(&machine, b"{", 0o644).unwrap();
        let html = report();
        let errors = html.find("<h2 id=\"errors\">Errors</h2>").expect("the Errors list");
        let list = &html[errors..errors + html[errors..].find("</ul>").unwrap()];
        assert!(list.contains("<li><span class=\"status status-error\">Error</span> <span class=\"pre\">corrupt ") && list.contains(&esc(&machine)), "{html}");
        let note = html.find(heading).expect("the note's section");
        assert!(errors < note && note < html.find("<section class=\"rsop\" id=\"rsop-0\">").unwrap());
        let section = &html[note..note + html[note..].find("</section>").unwrap()];
        assert!(
            section.contains(&format!("<p class=\"note\">{UNREADABLE_COMPUTER} See <a href=\"#errors\">Errors</a>:</p>\n<p class=\"pre\">corrupt ")),
            "{section}"
        );
        assert!(section.contains(&esc(&machine)), "{section}");
        assert!(!html.contains(&nothing_applied), "the report says both that the result is unreadable and that none was applied:\n{html}");
        assert!(html.contains("<li><a href=\"#no-computer\">COMPUTER linux01.corp.example.com</a></li>"), "{html}");

        // A result that is not the computer's in its place: unreadable too, not a second user's section (#135).
        std::fs::copy(sys.path(format!("{}/rsop/user-jdoe.json", crate::state_paths::STATE_DIR)), sys.path(&machine)).unwrap();
        let html = report();
        assert!(html.contains(heading) && html.contains(UNREADABLE_COMPUTER) && html.contains("<h2 id=\"errors\">Errors</h2>"), "{html}");
        assert_eq!(html.matches("<span class=\"scope\">USER</span>").count(), 1, "{html}");

        // Present: its own section, and no note.
        rsop::save(&sys, "machine", &fixture()).unwrap();
        let html = report();
        assert!(html.contains("<section class=\"rsop\" id=\"rsop-0\">\n<h2><span class=\"scope\">COMPUTER</span> LINUX01$</h2>"), "{html}");
        assert!(html.contains("<section class=\"rsop\" id=\"rsop-1\">\n<h2><span class=\"scope\">USER</span> jdoe</h2>"), "{html}");
        assert!(!html.contains("no-computer") && !html.contains(&nothing_applied) && !html.contains(UNREADABLE_COMPUTER), "{html}");
        assert!(!render_html(&present(vec![fixture()]), &host()).contains("no-computer"));
    }

    #[test]
    fn collect_adds_one_user_or_every_saved_user() {
        let (_d, sys, _fake) = testing::sys();
        rsop::save(&sys, "machine", &fixture()).unwrap();
        for name in ["jdoe", "asmith"] {
            rsop::save(&sys, &rsop::key_for(&Principal::User { name: name.into(), ccache: None }), &bare("user", name)).unwrap();
        }
        let names = |c: Collected| c.rsops.into_iter().map(|r| r.principal).collect::<Vec<_>>();
        assert_eq!(names(collect(&sys, Some("CORP\\JDoe"), false).unwrap()), ["LINUX01$", "jdoe"]);
        assert_eq!(names(collect(&sys, None, true).unwrap()), ["LINUX01$", "asmith", "jdoe"]);
    }

    #[test]
    fn all_users_leaves_out_an_unreadable_user_result_and_names_it() {
        let (_d, sys, _fake) = testing::sys();
        rsop::save(&sys, "machine", &fixture()).unwrap();
        rsop::save(&sys, "user-jdoe", &bare("user", "jdoe")).unwrap();
        let broken = format!("{}/rsop/user-broken.json", crate::state_paths::STATE_DIR);
        sys.write_file(&broken, b"{", 0o644).unwrap();

        let c = collect(&sys, None, true).unwrap();
        assert_eq!(c.rsops.iter().map(|r| r.principal.as_str()).collect::<Vec<_>>(), ["LINUX01$", "jdoe"]);
        assert_eq!(c.unreadable.len(), 1);
        assert!(c.unreadable[0].contains(&broken) && c.unreadable[0].contains("EOF while parsing"), "{:?}", c.unreadable);

        assert_eq!(c.computer, Computer::Present);
        let html = render_html(&c, &host());
        let note = html.find("<h2 id=\"errors\">Errors</h2>").expect("the note");
        assert!(html[note..].contains(&format!("<span class=\"pre\">{}</span>", esc(&c.unreadable[0]))), "{html}");
        assert!(note < html.find("<main>").unwrap(), "the note is in the header");
        assert!(html.contains("<span class=\"scope\">USER</span> jdoe"));

        assert!(collect(&sys, None, false).unwrap().unreadable.is_empty());
        // The cache pruner must never work from a partial list.
        assert!(format!("{:#}", rsop::load_all(&sys).unwrap_err()).contains("user-broken.json"));

        sys.write_file(format!("{}/rsop/machine.json", crate::state_paths::STATE_DIR), b"{", 0o644).unwrap();
        assert!(format!("{:#}", collect(&sys, None, true).unwrap_err()).contains("machine.json"));
    }
}
