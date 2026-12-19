#!/usr/bin/env python3
"""Check the relative links and anchors of Markdown files (standard library only).

    python3 scripts/check-links.py README.md docs CONTRIBUTING.md SECURITY.md

Every argument is a Markdown file or a folder searched for *.md. For each inline link
`[text](target)` and reference definition `[name]: target` outside code, a relative
target must exist (file or folder) and its `#anchor`, when it points at a Markdown
file, must name a heading there, spelled as GitHub spells heading anchors. Web links
(http, https, mailto) are not fetched. Exits 1 and lists each broken link.
"""

import os
import re
import sys
import unicodedata

FENCE = re.compile(r"^ {0,3}(```|~~~)")
HEADING = re.compile(r"^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
# Link text may wrap onto the next lines of its paragraph, never across a blank line.
INLINE_LINK = re.compile(
    r"!?\[(?:[^\[\]\n]|\n(?![ \t]*\n)|\[[^\[\]\n]*\])*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)"
)
REF_DEF = re.compile(r"^ {0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+.*)?$")
CODE_SPAN = re.compile(r"(`+)(.+?)\1")
HTML_ID = re.compile(r"<a\s+(?:name|id)=\"([^\"]+)\"", re.I)


def slug(text):
    """GitHub's anchor for a heading's text."""
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)  # links: their text
    text = text.replace("`", "")
    text = re.sub(r"<[^>]+>", "", text)  # inline HTML
    out = []
    for ch in text.lower():
        cat = unicodedata.category(ch)
        if ch in " -_" or cat[0] in "LN" or cat == "Mn":
            out.append("-" if ch == " " else ch)
    return "".join(out)


def scan(path):
    """The anchors a file defines, and its links as (line number, target)."""
    anchors, links, seen = set(), [], {}
    fence = None
    prose = []  # the file's lines, code blocks, code spans and reference definitions blanked
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            m = FENCE.match(line)
            if m:
                if fence is None:
                    fence = m.group(1)
                elif m.group(1) == fence:
                    fence = None
                prose.append("")
                continue
            if fence is not None:
                prose.append("")
                continue
            h = HEADING.match(line)
            if h:
                base = slug(h.group(2))
                count = seen.get(base, 0)
                seen[base] = count + 1
                anchors.add(base if count == 0 else f"{base}-{count}")
            anchors.update(HTML_ID.findall(line))
            text = CODE_SPAN.sub("", line)
            d = REF_DEF.match(text)
            if d:
                links.append((n, d.group(1)))
                text = ""
            prose.append(text)
    # Inline links over the whole text, so that one whose text wraps is still found;
    # its line number is the line of its target.
    whole = "\n".join(prose)
    for m in INLINE_LINK.finditer(whole):
        links.append((whole.count("\n", 0, m.start(1)) + 1, m.group(1)))
    links.sort()
    return anchors, links


def files(args):
    for arg in args:
        if os.path.isdir(arg):
            for root, dirs, names in os.walk(arg):
                dirs.sort()
                for name in sorted(names):
                    if name.endswith(".md"):
                        yield os.path.join(root, name)
        elif os.path.isfile(arg):
            yield arg
        else:
            sys.exit(f"check-links: {arg}: no such file or folder")


def main(args):
    if not args:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    cache = {}

    def anchors_of(path):
        if path not in cache:
            cache[path] = scan(path)[0]
        return cache[path]

    broken = 0
    checked = 0
    for path in files(args):
        _, links = scan(path)
        for n, target in links:
            if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I):
                continue  # http:, https:, mailto:
            checked += 1
            file_part, _, anchor = target.partition("#")
            dest = os.path.normpath(os.path.join(os.path.dirname(path), file_part)) if file_part else path
            problem = None
            if not os.path.exists(dest):
                problem = f"{file_part} does not exist"
            elif anchor and dest.endswith(".md") and os.path.isfile(dest):
                if anchor not in anchors_of(dest):
                    problem = f"{dest} has no heading #{anchor}"
            if problem:
                broken += 1
                print(f"{path}:{n}: {target}: {problem}")
    print(f"{checked} relative links checked, {broken} broken", file=sys.stderr)
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
