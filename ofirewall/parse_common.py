from __future__ import annotations

import re
import shlex
from typing import List, Set

def _split_args(line: str) -> List[str]:
    try:
        return shlex.split(line, posix=True)
    except ValueError:
        return line.split()

_STATE_NORMAL = {"ESTABLISHED", "RELATED", "NEW", "INVALID", "UNTRACKED", "SNAT", "DNAT"}

def _parse_state(text: str) -> Set[str]:
    return {s.strip().upper() for s in re.split(r"[,\s{}]+", text) if s.strip()}
