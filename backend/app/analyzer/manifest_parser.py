from __future__ import annotations

import json
import re
from typing import List, Tuple


def parse_manifest(content: str, ecosystem: str) -> List[Tuple[str, str]]:
    """Parse requirements.txt, pyproject.toml, or package.json into (name, version_spec) pairs."""
    deps: List[Tuple[str, str]] = []
    eco = ecosystem.lower()

    if eco == "npm" or content.lstrip().startswith("{"):
        try:
            data = json.loads(content)
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                block = data.get(section, {})
                if isinstance(block, dict):
                    for pkg, ver in block.items():
                        deps.append((str(pkg).strip(), str(ver).strip()))
            if deps:
                return deps
        except json.JSONDecodeError:
            pass

    # requirements.txt / line-based
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # Strip inline comments
        line = line.split("#", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*([=<>!~].*)?$", line)
        if m:
            deps.append((m.group(1), (m.group(2) or "latest").strip()))
    return deps
