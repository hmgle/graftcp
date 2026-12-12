#!/usr/bin/env python3
"""Verify relative Markdown links, heading anchors, and packaged doc paths."""

from __future__ import annotations

import argparse
import glob
import os
import re
import sys
import unicodedata

LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
HEADING_RE = re.compile(r"^#{1,6}\s+(.*)$")
NFPM_SRC_RE = re.compile(r"^\s*-\s*src:\s*(\S+)\s*$")
NFPM_DST_RE = re.compile(r"^\s*dst:\s*(\S+)\s*$")

DOC_PREFIX = "/usr/share/doc/graftcp/"


def github_slug(heading: str) -> str:
    text = heading.strip().replace("`", "").lower()
    out: list[str] = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch in (" ", "-"):
            out.append("-")
        elif ch == "_" or cat.startswith(("L", "N")):
            out.append(ch)
    return "".join(out)


def collect_headings(path: str) -> set[str]:
    headings: set[str] = set()
    counts: dict[str, int] = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            m = HEADING_RE.match(line)
            if not m:
                continue
            base = github_slug(m.group(1))
            idx = counts.get(base, 0)
            counts[base] = idx + 1
            headings.add(base if idx == 0 else f"{base}-{idx}")
    return headings


def check_markdown_tree(root: str, md_rel_paths: list[str], label: str) -> list[str]:
    if not md_rel_paths:
        return [f"[{label}] no Markdown files found under {root}"]
    headings_by_rel = {
        rel: collect_headings(os.path.join(root, rel)) for rel in md_rel_paths
    }
    errors: list[str] = []
    for rel in md_rel_paths:
        full_path = os.path.join(root, rel)
        with open(full_path, encoding="utf-8") as fh:
            content = fh.read()
        for m in LINK_RE.finditer(content):
            target = m.group(1).strip()
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            path_part, _, anchor = target.partition("#")
            resolved_rel = (
                os.path.normpath(os.path.join(os.path.dirname(rel), path_part))
                if path_part
                else rel
            )
            if resolved_rel.startswith(".."):
                errors.append(f"[{label}] {rel}: link escapes doc root -> {target}")
                continue
            resolved_abs = os.path.join(root, resolved_rel)
            if not os.path.exists(resolved_abs):
                errors.append(f"[{label}] {rel}: broken link -> {target}")
                continue
            if anchor and resolved_rel in headings_by_rel:
                if anchor not in headings_by_rel[resolved_rel]:
                    errors.append(f"[{label}] {rel}: broken anchor -> {target}")
    return errors


def parse_nfpm_doc_map(repo_root: str) -> dict[str, str]:
    """Return mapping of packaged relative path -> repo source path under /usr/share/doc/graftcp/."""
    nfpm_path = os.path.join(repo_root, "packaging", "nfpm.yaml")
    entries: list[tuple[str, str]] = []
    current_src: str | None = None
    with open(nfpm_path, encoding="utf-8") as fh:
        for line in fh:
            m_src = NFPM_SRC_RE.match(line)
            if m_src:
                current_src = m_src.group(1)
                continue
            m_dst = NFPM_DST_RE.match(line)
            if m_dst and current_src is not None:
                entries.append((current_src, m_dst.group(1)))
                current_src = None

    packaged: dict[str, str] = {}
    for src, dst in entries:
        if not dst.startswith(DOC_PREFIX):
            continue
        dst_rel = dst[len(DOC_PREFIX) :]
        src_pattern = os.path.join(repo_root, src.removeprefix("./"))
        matches = sorted(glob.glob(src_pattern))
        if not matches:
            raise RuntimeError(f"packaging/nfpm.yaml: src matches no files: {src}")
        for match in matches:
            rel_dst = (
                os.path.join(dst_rel, os.path.basename(match))
                if dst.endswith("/")
                else dst_rel
            )
            packaged[os.path.normpath(rel_dst)] = match
    return packaged


def check_packaged_links(repo_root: str) -> list[str]:
    packaged = parse_nfpm_doc_map(repo_root)
    md_entries = {
        rel: src for rel, src in packaged.items() if rel.endswith(".md") and rel != "CHANGELOG.md"
    }
    if not md_entries:
        return ["[package] no packaged Markdown files found in packaging/nfpm.yaml"]
    headings_by_rel = {rel: collect_headings(src) for rel, src in md_entries.items()}
    errors: list[str] = []
    for rel, src in sorted(md_entries.items()):
        with open(src, encoding="utf-8") as fh:
            content = fh.read()
        for m in LINK_RE.finditer(content):
            target = m.group(1).strip()
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            path_part, _, anchor = target.partition("#")
            resolved_rel = (
                os.path.normpath(os.path.join(os.path.dirname(rel), path_part))
                if path_part
                else rel
            )
            if resolved_rel not in packaged:
                errors.append(
                    f"[package] {rel}: relative link not present in package -> {target}"
                )
                continue
            if anchor and resolved_rel in headings_by_rel:
                if anchor not in headings_by_rel[resolved_rel]:
                    errors.append(f"[package] {rel}: broken anchor -> {target}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--doc-root",
        help="Optional unpacked /usr/share/doc/graftcp directory to verify directly",
    )
    args = parser.parse_args()

    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    errors: list[str] = []

    if args.doc_root:
        doc_root = os.path.abspath(args.doc_root)
        md_files = sorted(
            os.path.relpath(p, doc_root)
            for p in glob.glob(os.path.join(doc_root, "**", "*.md"), recursive=True)
            if os.path.basename(p) != "CHANGELOG.md"
        )
        errors.extend(check_markdown_tree(doc_root, md_files, f"doc-root:{doc_root}"))
    else:
        repo_md = sorted(
            [
                p
                for p in ("README.md", "README.zh-CN.md")
                if os.path.exists(os.path.join(repo_root, p))
            ]
            + [
                os.path.relpath(p, repo_root)
                for p in glob.glob(os.path.join(repo_root, "doc", "*.md"))
            ]
        )
        errors.extend(check_markdown_tree(repo_root, repo_md, "repo"))
        errors.extend(check_packaged_links(repo_root))

    if errors:
        for err in errors:
            print(err, file=sys.stderr)
        return 1

    print("Documentation links and anchors verified OK.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
