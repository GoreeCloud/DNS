from pathlib import Path
from urllib.parse import unquote
import re
required=['README.md','DESCRIPTION.md','PROJECT.md','ROADMAP.md','PLANNED FEATURES.md','IMPLEMENTED FEATURES.md','ARCHITECTURE.md','SECURITY.md','PRIVACY.md','CHANGELOG.md','LICENSE','AGENTS.md','docs/CHANGELOGS.md','docs/IMPLEMENTED FEATURES.md','docs/PLANNED FEATURES.md','docs/ROADMAP.md','docs/COMPETITIVE-OBJECTIVES.md','docs/INTEGRATIONS.md','docs/threat-model.md','docs/forwarding.md','docs/dnssec.md','docs/service.md','docs/filters.md']
for name in required:
    assert Path(name).is_file() and Path(name).stat().st_size, name
for file in [*Path('.').glob('*.md'),*Path('docs').glob('*.md')]:
    content=file.read_text(encoding='utf-8')
    assert content.startswith('# '),file
    for link in re.findall(r'\]\(([^)]+)\)',content):
        if '://' not in link and not link.startswith('#'):
            assert (file.parent/unquote(link.split('#')[0])).exists(),(file,link)
assert 'No DNS service is released or deployed' in Path('IMPLEMENTED FEATURES.md').read_text()
print('Documentation checks passed')
