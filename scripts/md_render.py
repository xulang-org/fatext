#!/usr/bin/env python3
"""Minimal deterministic Markdown-to-HTML renderer for fatext v4.0 static docs."""
from __future__ import annotations

import html
import re


def slugify(text: str) -> str:
    clean = re.sub(r"<[^>]+>", "", text)
    clean = re.sub(r"[^a-zA-Z0-9\s_-]", "", clean).strip().lower()
    return re.sub(r"[\s_]+", "-", clean) or "section"


def _render_inline_noncode(escaped: str) -> str:
    out = re.sub(
        r"\[([^\]]+)\]\((https?://[^)\s]+|/[^)\s]*)\)",
        lambda m: f'<a href="{m.group(2)}">{m.group(1)}</a>',
        escaped,
    )
    out = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", out)
    return out


def render_inline(text: str) -> str:
    parts: list[str] = []
    pos = 0
    for m in re.finditer(r"`([^`]+)`", text):
        parts.append(_render_inline_noncode(html.escape(text[pos : m.start()])))
        parts.append(f"<code>{html.escape(m.group(1))}</code>")
        pos = m.end()
    parts.append(_render_inline_noncode(html.escape(text[pos:])))
    return "".join(parts)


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
            out.append(f'<pre class="term">{html.escape(chr(10).join(math_lines))}</pre>')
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
            headers = [c.strip() for c in stripped.strip("|").split("|")]
            i += 2
            rows: list[list[str]] = []
            while i < n and lines[i].strip().startswith("|"):
                rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            thead = "".join(f"<th>{render_inline(h)}</th>" for h in headers)
            tbody_rows = [f"<tr>{''.join(f'<td>{render_inline(c)}</td>' for c in r)}</tr>" for r in rows]
            out.append(f'<table class="kv"><thead><tr>{thead}</tr></thead><tbody>{"".join(tbody_rows)}</tbody></table>')
            continue

        if re.match(r"^([-*]|\d+\.)\s+", stripped):
            items: list[str] = []
            while i < n and re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]):
                item_txt = re.sub(r"^\s*([-*]|\d+\.)\s+", "", lines[i]).strip()
                i += 1
                while i < n and lines[i].startswith("   ") and not re.match(r"^\s*([-*]|\d+\.)\s+", lines[i]):
                    if lines[i].strip().startswith("```"):
                        break
                    item_txt += " " + lines[i].strip()
                    i += 1
                items.append(f"<li>{render_inline(item_txt)}</li>")
            out.append(f'<ul class="policy-list">{"".join(items)}</ul>')
            continue

        para_lines = [stripped]
        i += 1
        while i < n and lines[i].strip() and not re.match(r"^(#{1,3}\s|```|\$\$|\||[-*]\s|\d+\.\s)", lines[i].strip()):
            para_lines.append(lines[i].strip())
            i += 1
        joined = " ".join(para_lines)
        if not summary:
            summary = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", re.sub(r"[`*_]", "", joined))[:180]
        out.append(f'<p class="help-p">{render_inline(joined)}</p>')

    return title, summary, "\n".join(out)
