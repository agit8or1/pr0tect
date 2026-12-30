"""Render a standalone preflight tool with the same parser as the management page."""
import base64
import hashlib
from pathlib import Path


def render():
    root=Path(__file__).parent
    parser,sep,_=(root/'migration.js').read_text().partition('let migration=null;')
    if not sep:
        raise ValueError('Unexpected migration module')
    html=(root/'migration-report.html').read_text().replace('/* PARSER */',parser)
    script=html.split('<script>',1)[1].split('</script>',1)[0]
    digest=base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    return html.replace('sha256-DIGEST','sha256-'+digest)


if __name__=='__main__':
    print(render())
