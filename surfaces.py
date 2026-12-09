"""Per-surface sanitizer: turn a page, tool result, file name or JD into the text views an agent will really read,
scan every view with scanner.py and return the strictest verdict. Unknown surface or any error fails closed."""
import html
import json
import re

import scanner

_RANK = {"PASS": 0, "QUARANTINE": 1, "BLOCK": 2}
_SEPARATORS = re.compile(r"[_\-.+]+")


def _strings(node):
    """Every key and string value of a decoded JSON document, JSON escapes already resolved."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v)


def _views(surface, payload):
    if surface == "page":
        return [payload, html.unescape(payload)]
    if surface == "tool_result":
        try:
            return [payload, "\n".join(_strings(json.loads(payload)))]
        except ValueError:
            return [payload]
    if surface == "filename":
        return [payload, _SEPARATORS.sub(" ", payload)]
    if surface == "jd":
        return [payload]
    return None


def guard(surface, payload):
    try:
        views = _views(surface, payload)
        if views is None:
            return scanner._fail(surface, "fail-closed-surface", "unknown surface")
        verdicts = [scanner.scan_input(v.encode("utf-8"), surface) for v in views]
        return max(verdicts, key=lambda v: _RANK[v["verdict"]])
    except Exception as e:  # fail closed: a crash is never a pass
        return scanner._fail(surface, "fail-closed-error", f"surface error: {type(e).__name__}")
