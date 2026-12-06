from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import List, Optional


@dataclass
class Finding:
    severity: str
    code: str
    path: str
    message: str


@dataclass
class FormatResult:
    key: str
    kind: str
    canonical_signature: Optional[str]
    selector: Optional[str]
    type_hash: Optional[str]
    named_parameters: List[str]
    covered_parameters: List[str]
    uncovered_parameters: List[str]

    def to_dict(self):
        return asdict(self)
