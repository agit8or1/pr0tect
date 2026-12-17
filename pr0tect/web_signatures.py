"""Small, versioned set of live request indicators. No external feeds or raw event storage."""
import json
import re
from urllib.parse import unquote_to_bytes

from .transport import values

PACK = 'basic-v1'
BODY_LIMIT = 64 * 1024
JSON_NODES = 2048
# Deliberately narrow literal indicators, not a CVE or exploit coverage claim.
# No user-supplied expressions or unbounded nested regex quantifiers.
RULES = (
    ('path_traversal', re.compile(rb'(?:^|[/\\=?&])\.\.(?:[/\\?&]|$)')),
    ('script_markup', re.compile(rb'<\s*(?:/\s*)?script(?:\s|/|>)')),
    ('sql_union', re.compile(rb'\bunion\s+(?:all\s+)?select\b')),
)


def inspect(message):
    """Return distinct matched IDs and whether any body was unavailable.

    The target and supported body values are examined as bytes, case-folded
    for ASCII and with at most two percent-decoding passes. Unsupported or
    malformed bodies are counted separately, not treated as clean or denied.
    """
    hits = set()

    def scan(data, *, form=False):
        if form:
            data = data.replace(b'+', b' ')
        for step in range(3):
            lower = data.lower()
            for name, expression in RULES:
                if name not in hits and expression.search(lower):
                    hits.add(name)
            if step == 2:
                break
            decoded = unquote_to_bytes(data)
            if decoded == data:
                break
            data = decoded

    scan(message.head.target, form=True)
    body = message.body
    if not body:
        return hits, False
    headers = message.head.headers
    encoding = values(headers, b'content-encoding')
    media = values(headers, b'content-type')
    if len(body) > BODY_LIMIT or (encoding and [v.lower() for v in encoding] != [b'identity']) or len(media) != 1:
        return hits, True
    kind = media[0].split(b';', 1)[0].strip().lower()
    if kind == b'application/x-www-form-urlencoded':
        scan(body, form=True)
    elif kind == b'text/plain':
        scan(body)
    elif kind == b'application/json':
        try:
            # Preserve repeated object names and all string values. Different
            # application parsers may select different duplicate values.
            pending = [json.loads(body.decode('utf-8'),
                                  object_pairs_hook=lambda pairs: [item for pair in pairs for item in pair])]
            for _ in range(JSON_NODES):
                if not pending:
                    break
                node = pending.pop()
                if isinstance(node, str):
                    scan(node.encode('utf-8'))
                elif isinstance(node, list):
                    pending.extend(node)
                if len(pending) > JSON_NODES:
                    return hits, True
            if pending:
                return hits, True
        except (ValueError, RecursionError):
            return hits, True
    else:
        return hits, True
    return hits, False
