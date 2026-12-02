#!/usr/bin/env python3
"""Minimal deterministic Zero-JS Markdown + LaTeX-to-HTML renderer for fatext v4.0 static docs."""
from __future__ import annotations

import html
import re


def slugify(text: str) -> str:
    clean = re.sub(r"<[^>]+>", "", text)
    clean = re.sub(r"[^a-zA-Z0-9\s_-]", "", clean).strip().lower()
    return re.sub(r"[\s_]+", "-", clean) or "section"


_MATH_BLACKBOARD = {"G": "𝔾", "N": "ℕ", "Z": "ℤ"}
_MATH_CAL = {
    "A": "𝒜",
    "B": "ℬ",
    "C": "𝒞",
    "E": "ℰ",
    "G": "𝒢",
    "H": "ℋ",
    "I": "ℐ",
    "M": "ℳ",
    "O": "𝒪",
    "R": "ℛ",
    "S": "𝒮",
}

_MATH_SYMBOLS = [
    ("\\xleftarrow", "←"),
    ("\\iff", "⟺"),
    ("\\leftarrow", "←"),
    ("\\to", "→"),
    ("\\sqsubseteq", "⊑"),
    ("\\sqsubset", "⊏"),
    ("\\subseteq", "⊆"),
    ("\\setminus", "∖"),
    ("\\emptyset", "∅"),
    ("\\parallel", "‖"),
    ("\\approx", "≈"),
    ("\\preceq", "⪯"),
    ("\\square", "∎"),
    ("\\forall", "∀"),
    ("\\bigcup", "⋃"),
    ("\\lfloor", "⌊"),
    ("\\rfloor", "⌋"),
    ("\\lceil", "⌈"),
    ("\\rceil", "⌉"),
    ("\\sqcup", "⊔"),
    ("\\oplus", "⊕"),
    ("\\times", "×"),
    ("\\cdot", "·"),
    ("\\dots", "…"),
    ("\\alpha", "α"),
    ("\\sigma", "σ"),
    ("\\delta", "δ"),
    ("\\Omega", "Ω"),
    ("\\ell", "ℓ"),
    ("\\pi", "π"),
    ("\\Pi", "Π"),
    ("\\le", "≤"),
    ("\\ge", "≥"),
    ("\\ne", "≠"),
    ("\\in", "∈"),
    ("\\land", "∧"),
    ("\\lor", "∨"),
    ("\\top", "⊤"),
    ("\\cap", "∩"),
    ("\\Pr", "Pr"),
    ("\\arg", "arg"),
    ("\\min", "min"),
    ("\\max", "max"),
    ("\\sup", "sup"),
    ("\\exp", "exp"),
    ("\\log", "log"),
]

_SIMPLE_TOKENS = {"\\quad", "\\;", "\\,", "\\!", "\\left", "\\right", "\\middle", "\\{", "\\}", "\\_", "\\$"}


def _read_balanced_arg(s: str, pos: int) -> tuple[str, int]:
    while pos < len(s) and s[pos] == " ":
        pos += 1
    if pos >= len(s):
        return "", pos
    if s[pos] == "{":
        depth = 1
        start = pos + 1
        i = start
        while i < len(s) and depth > 0:
            if s[i] == "\\" and i + 1 < len(s):
                i += 2
                continue
            if s[i] == "{":
                depth += 1
            elif s[i] == "}":
                depth -= 1
                if depth == 0:
                    return s[start:i], i + 1
            i += 1
        return s[start:], len(s)
    if s[pos] == "\\":
        m = re.match(r"\\[a-zA-Z]+|\\.", s[pos:])
        if m:
            tok = m.group(0)
            return tok, pos + len(tok)
    return s[pos], pos + 1


def _strip_math_sizing(tex: str) -> str:
    tex = re.sub(r"\\(?:left|right|middle)\s*([()\[\]|.]|\\[{}|])", r"\1", tex)
    return re.sub(r"\\(?:left|right|middle)\b", "", tex)


def _math_inner_to_html(tex: str) -> str:
    tex = _strip_math_sizing(tex)
    out: list[str] = []
    i = 0
    n = len(tex)
    while i < n:
        ch = tex[i]
        if ch == "\\":
            if tex.startswith("\\quad", i) and (i + 5 == n or not tex[i + 5].isalpha()):
                out.append("&emsp;")
                i += 5
                continue
            if i + 1 < n and tex[i + 1] in ";,!":
                out.append(" " if tex[i + 1] == ";" else "")
                i += 2
                continue
            if i + 1 < n and tex[i + 1] in "{}_$":
                out.append(html.escape(tex[i + 1]))
                i += 2
                continue
            m_cmd = re.match(r"\\([a-zA-Z]+)", tex[i:])
            if m_cmd:
                cmd = m_cmd.group(1)
                j = i + len(m_cmd.group(0))
                if cmd in ("frac", "tfrac"):
                    num, j = _read_balanced_arg(tex, j)
                    den, j = _read_balanced_arg(tex, j)
                    out.append(
                        f'<span class="mfrac"><span class="mnum">{_math_inner_to_html(num)}</span>'
                        f'<span class="mden">{_math_inner_to_html(den)}</span></span>'
                    )
                    i = j
                    continue
                if cmd == "stackrel":
                    top, j = _read_balanced_arg(tex, j)
                    bot, j = _read_balanced_arg(tex, j)
                    out.append(
                        f'<span class="mstack"><span class="mtop">{_math_inner_to_html(top)}</span>'
                        f'<span class="mbot">{_math_inner_to_html(bot)}</span></span>'
                    )
                    i = j
                    continue
                if cmd == "xleftarrow":
                    top, j = _read_balanced_arg(tex, j)
                    out.append(
                        f'<span class="mstack"><span class="mtop">{_math_inner_to_html(top)}</span>'
                        f'<span class="mbot">&larr;</span></span>'
                    )
                    i = j
                    continue
                if cmd == "pmod":
                    arg, j = _read_balanced_arg(tex, j)
                    out.append(f" (mod {_math_inner_to_html(arg)})")
                    i = j
                    continue
                if cmd in ("text", "mathrm"):
                    arg, j = _read_balanced_arg(tex, j)
                    arg_unesc = arg.replace("\\_", "_").replace("\\n", "\\n")
                    out.append(f'<span class="mrm">{html.escape(arg_unesc)}</span>')
                    i = j
                    continue
                if cmd == "mathbb":
                    arg, j = _read_balanced_arg(tex, j)
                    mapped = "".join(_MATH_BLACKBOARD.get(c, c) for c in arg.strip())
                    out.append(html.escape(mapped))
                    i = j
                    continue
                if cmd == "mathcal":
                    arg, j = _read_balanced_arg(tex, j)
                    mapped = "".join(_MATH_CAL.get(c, c) for c in arg.strip())
                    out.append(f'<span class="mcal">{html.escape(mapped)}</span>')
                    i = j
                    continue
                full_cmd = "\\" + cmd
                replaced = None
                for sym, uni in _MATH_SYMBOLS:
                    if sym == full_cmd:
                        replaced = uni
                        break
                if replaced is not None:
                    out.append(html.escape(replaced))
                    i = j
                    if i < n and tex[i] == " ":
                        i += 1
                        out.append(" ")
                    continue
                out.append(html.escape(cmd))
                i = j
                continue
            out.append(html.escape(ch))
            i += 1
            continue

        if ch in ("^", "_"):
            tag = "sup" if ch == "^" else "sub"
            arg, j = _read_balanced_arg(tex, i + 1)
            out.append(f"<{tag}>{_math_inner_to_html(arg)}</{tag}>")
            i = j
            continue

        if ch in "{}":
            i += 1
            continue

        out.append(html.escape(ch))
        i += 1

    return "".join(out)


def render_math_html(tex: str, *, display: bool = False) -> str:
    rendered = _math_inner_to_html(tex.strip())
    if display:
        return f'<div class="math-block">{rendered}</div>'
    return f'<span class="math">{rendered}</span>'


def render_math_plain(tex: str) -> str:
    """Convert LaTeX math into clean Unicode plain text for <meta> descriptions."""
    html_str = _math_inner_to_html(tex.strip())
    html_str = re.sub(
        r'<span class="mfrac"><span class="mnum">(.*?)</span><span class="mden">(.*?)</span></span>',
        r"(\1)/(\2)",
        html_str,
    )
    html_str = re.sub(r"<[^>]+>", "", html_str)
    return html.unescape(re.sub(r"\s+", " ", html_str)).strip()


def _split_table_row(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not s.endswith("\\|"):
        s = s[:-1]
    cells: list[str] = []
    cur: list[str] = []
    i = 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s) and s[i + 1] == "|":
            cur.append("|")
            i += 2
            continue
        if s[i] == "|":
            cells.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(s[i])
        i += 1
    cells.append("".join(cur).strip())
    return cells


def _render_inline_noncode(escaped: str) -> str:
    out = re.sub(
        r"\[([^\]]+)\]\((https?://[^)\s]+|/[^)\s]*)\)",
        lambda m: f'<a href="{m.group(2)}">{m.group(1)}</a>',
        escaped,
    )
    out = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", out)
    out = re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"<em>\1</em>", out)
    return out


def render_inline(text: str) -> str:
    tokens: list[tuple[str, str]] = []

    def _stash(kind: str, rendered_html: str) -> str:
        idx = len(tokens)
        tokens.append((kind, rendered_html))
        return f"\x00TOK{idx}\x00"

    # 1. Extract inline code spans
    buf: list[str] = []
    pos = 0
    for m in re.finditer(r"`([^`]+)`", text):
        buf.append(text[pos : m.start()])
        buf.append(_stash("code", f"<code>{html.escape(m.group(1))}</code>"))
        pos = m.end()
    buf.append(text[pos:])
    stage1 = "".join(buf)

    # 2. Extract $$...$$ and $...$ math spans (ignoring escaped \$)
    buf2: list[str] = []
    i = 0
    n = len(stage1)
    while i < n:
        if stage1[i] == "\\" and i + 1 < n and stage1[i + 1] == "$":
            buf2.append("$")
            i += 2
            continue
        if stage1.startswith("$$", i):
            end = stage1.find("$$", i + 2)
            if end != -1:
                buf2.append(_stash("math", render_math_html(stage1[i + 2 : end], display=False)))
                i = end + 2
                continue
        if stage1[i] == "$":
            j = i + 1
            found = -1
            while j < n:
                if stage1[j] == "\n":
                    break
                if stage1[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if stage1[j] == "$":
                    found = j
                    break
                j += 1
            if found != -1 and found > i + 1:
                buf2.append(_stash("math", render_math_html(stage1[i + 1 : found], display=False)))
                i = found + 1
                continue
        buf2.append(stage1[i])
        i += 1
    stage2 = "".join(buf2)

    # 3. Escape remaining text and format links / bold / italics
    rendered = _render_inline_noncode(html.escape(stage2))

    # 4. Restore stashed code & math tokens
    return re.sub(r"\x00TOK(\d+)\x00", lambda m: tokens[int(m.group(1))][1], rendered)


def _clean_summary(text: str) -> str:
    no_links = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    no_code = re.sub(r"`([^`]+)`", r"\1", no_links)
    no_math = re.sub(r"\$\$([^$]+)\$\$|\$([^$\n]+)\$", lambda m: render_math_plain(m.group(1) or m.group(2)), no_code)
    no_bold = re.sub(r"\*\*([^*]+)\*\*", r"\1", no_math)
    no_ital = re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"\1", no_bold)
    cleaned = re.sub(r"\s+", " ", no_ital.replace("\\$", "$")).strip()
    if len(cleaned) <= 180:
        return cleaned
    cut = cleaned[:179]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    cut = cut.rstrip(" ,;:(-[")
    return cut + "…"


def render_markdown(md_text: str) -> tuple[str, str, str]:
    lines = md_text.splitlines()
    title = "fatext v4.0"
    summary = ""
    out: list[str] = []
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
            continue

        if stripped.startswith("```"):
            i += 1
            code_lines: list[str] = []
            while i < n and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            i += 1
            out.append(f'<pre class="term">{html.escape(chr(10).join(code_lines))}</pre>')
            continue

        if stripped.startswith("$$"):
            math_lines = [stripped]
            if not (stripped.endswith("$$") and len(stripped) > 4):
                i += 1
                while i < n:
                    math_lines.append(lines[i].strip())
                    if lines[i].strip().endswith("$$"):
                        break
                    i += 1
            i += 1
            inner_tex = "\n".join(math_lines).strip()
            if inner_tex.startswith("$$"):
                inner_tex = inner_tex[2:]
            if inner_tex.endswith("$$"):
                inner_tex = inner_tex[:-2]
            out.append(render_math_html(inner_tex, display=True))
            continue

        m_h = re.match(r"^(#{1,3})\s+(.+)$", stripped)
        if m_h:
            level = len(m_h.group(1))
            raw_h = m_h.group(2).strip()
            if level == 1 and title == "fatext v4.0":
                title = re.sub(r"`([^`]+)`", r"\1", raw_h)
            hid = slugify(raw_h)
            cls = ' class="sec-h"' if level == 2 else ""
            inner = f"<span>{render_inline(raw_h)}</span>" if level == 2 else render_inline(raw_h)
            out.append(f'<h{level}{cls} id="{hid}">{inner}</h{level}>')
            i += 1
            continue

        if stripped.startswith("|") and i + 1 < n and re.match(r"^\|\s*:?-", lines[i + 1].strip()):
            headers = _split_table_row(stripped)
            i += 2
            rows: list[list[str]] = []
            while i < n and lines[i].strip().startswith("|"):
                rows.append(_split_table_row(lines[i]))
                i += 1
            thead = "".join(f"<th>{render_inline(h)}</th>" for h in headers)
            tbody_rows = [f"<tr>{''.join(f'<td>{render_inline(c)}</td>' for c in r)}</tr>" for r in rows]
            out.append(f'<table class="kv"><thead><tr>{thead}</tr></thead><tbody>{"".join(tbody_rows)}</tbody></table>')
            continue

        m_li = re.match(r"^([-*]|\d+\.)\s+", stripped)
        if m_li:
            is_ordered = m_li.group(1).endswith(".")
            start_num = int(m_li.group(1)[:-1]) if is_ordered else 1
            list_pat = r"^\s*\d+\.\s+" if is_ordered else r"^\s*[-*]\s+"
            tag = "ol" if is_ordered else "ul"
            cls = "policy-list ordered" if is_ordered else "policy-list"
            start_attr = f' start="{start_num}"' if (is_ordered and start_num != 1) else ""
            items: list[str] = []
            while i < n and re.match(list_pat, lines[i]):
                item_txt = re.sub(list_pat, "", lines[i]).strip()
                i += 1
                while i < n and lines[i].startswith("   ") and not re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]):
                    if lines[i].strip().startswith("```"):
                        break
                    item_txt += " " + lines[i].strip()
                    i += 1
                items.append(f"<li>{render_inline(item_txt)}</li>")
            out.append(f'<{tag} class="{cls}"{start_attr}>{"".join(items)}</{tag}>')
            continue

        para_lines = [stripped]
        i += 1
        while i < n and lines[i].strip() and not re.match(r"^(#{1,3}\s|```|\$\$|\||[-*]\s|\d+\.\s)", lines[i].strip()):
            para_lines.append(lines[i].strip())
            i += 1
        joined = " ".join(para_lines)
        if not summary:
            summary = _clean_summary(joined)
        out.append(f'<p class="help-p">{render_inline(joined)}</p>')

    return title, summary, "\n".join(out)
