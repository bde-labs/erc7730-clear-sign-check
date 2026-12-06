from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Optional, Tuple


class PathError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class ParsedPath:
    root: Optional[str]
    segments: Tuple[str, ...]

    def normalized(self, prefix: Optional[str] = None) -> str:
        if self.root:
            return self.root + '.' + '.'.join(self.segments)
        return (prefix if prefix is not None else '#') + '.' + '.'.join(self.segments)


_SEGMENT = re.compile(r'(?:[A-Za-z_][A-Za-z0-9_]*|\[(?:-?(?:0|[1-9][0-9]*))?:(?:-?(?:0|[1-9][0-9]*))?\]|\[-?(?:0|[1-9][0-9]*)\]|\[\])\Z')


def parse_erc7730_path(raw: str) -> ParsedPath:
    if not isinstance(raw, str) or not raw or any(not 0x21 <= ord(c) <= 0x7e for c in raw):
        raise PathError('path_invalid_syntax', 'Path must contain printable non-whitespace ASCII.')
    if '..' in raw:
        raise PathError('path_descendant_forbidden', 'Descendant paths are forbidden.')
    if '[?' in raw:
        raise PathError('path_filter_forbidden', 'Filters are forbidden.')
    if re.search(r'\[[^\]]*:[^\]]*:[^\]]*\]', raw):
        raise PathError('path_stepped_slice', 'Stepped slices are forbidden.')
    if re.search(r'[^.]\[', raw):
        raise PathError('path_missing_dot_bracket', "A dot is required before '['.")
    root = raw[0] if raw[0] in '#$@' else None
    if root:
        if len(raw) < 3 or raw[1] != '.':
            raise PathError('path_invalid_syntax', 'Root must be followed by a dot and a segment.')
        body = raw[2:]
    else:
        body = raw
    segments = tuple(body.split('.'))
    if not all(_SEGMENT.fullmatch(segment) for segment in segments):
        raise PathError('path_invalid_syntax', 'Invalid path segment.')
    if root == '@' and segments not in (('from',), ('to',), ('value',), ('chainId',)):
        raise PathError('path_invalid_container_key', 'Invalid container key.')
    return ParsedPath(root, segments)
