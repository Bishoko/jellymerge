"""Minimal scoped WebDAV XML builder for PROPFIND responses."""

from __future__ import annotations

import email.utils
import os
import urllib.parse
from pathlib import Path
from xml.sax.saxutils import escape


def build_propfind_xml(base_href: str, target: Path, depth: str = "1") -> str:
    entries: list[tuple[str, Path]] = [(base_href, target)]
    if depth != "0" and target.is_dir():
        try:
            for child in sorted(target.iterdir(), key=lambda p: p.name.lower()):
                if child.name.startswith("."):
                    continue
                href = base_href.rstrip("/") + "/" + urllib.parse.quote(child.name)
                if child.is_dir():
                    href += "/"
                entries.append((href, child))
        except OSError:
            pass

    parts = ['<?xml version="1.0" encoding="utf-8"?>', '<D:multistatus xmlns:D="DAV:">']
    for href, p in entries:
        try:
            st = p.stat()
        except OSError:
            continue
        is_dir = p.is_dir()
        mtime = email.utils.formatdate(st.st_mtime, usegmt=True)
        disp = escape(p.name or os.path.basename(href.rstrip("/")))
        parts.append("<D:response>")
        parts.append(f"<D:href>{escape(href)}</D:href>")
        parts.append("<D:propstat><D:prop>")
        parts.append(f"<D:displayname>{disp}</D:displayname>")
        parts.append(f"<D:getlastmodified>{mtime}</D:getlastmodified>")
        if is_dir:
            parts.append("<D:resourcetype><D:collection/></D:resourcetype>")
        else:
            parts.append("<D:resourcetype/>")
            parts.append(f"<D:getcontentlength>{st.st_size}</D:getcontentlength>")
        parts.append("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>")
        parts.append("</D:response>")
    parts.append("</D:multistatus>")
    return "\n".join(parts)
