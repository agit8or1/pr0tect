"""Local management tools for the pr0tect web pilot."""

import json
from pathlib import Path

RELEASES = json.loads(Path(__file__).with_name('releases.json').read_text(encoding='utf-8'))
__version__ = RELEASES['versions'][0]['version']
