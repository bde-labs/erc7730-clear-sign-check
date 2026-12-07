from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Dict, List, Optional, Tuple

from .keccak import function_selector, type_hash


class SignatureError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Parameter:
    type: str
    name: Optional[str]
    components: Tuple['Parameter', ...] = ()


@dataclass(frozen=True)
class FunctionSignature:
    name: str
    parameters: Tuple[Parameter, ...]
    canonical_signature: str
    selector: str
    all_named: bool


@dataclass(frozen=True)
class EncodeType:
    primary: str
    structs: Dict[str, Tuple[Parameter, ...]]
    type_hash: str


_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*\Z')
_ARRAY = re.compile(r'\[(?:[1-9][0-9]*)?\]')


def _invalid(code: str = 'invalid_format_key') -> None:
    raise SignatureError(code, 'Invalid signature.')


def _primitive(base: str) -> bool:
    if base in ('address', 'bool', 'string', 'bytes'):
        return True
    match = re.fullmatch(r'(u?int|bytes)([0-9]+)', base)
    if not match:
        return False
    if match.group(2).startswith('0'):
        return False
    n = int(match.group(2))
    return 1 <= n <= 32 if match.group(1) == 'bytes' else 8 <= n <= 256 and n % 8 == 0


def _split(raw: str) -> List[str]:
    parts, start, depth = [], 0, 0
    for index, char in enumerate(raw):
        if char == '(':
            depth += 1
        elif char == ')':
            depth -= 1
            if depth < 0:
                _invalid()
        elif char == ',' and depth == 0:
            parts.append(raw[start:index])
            start = index + 1
    if depth:
        _invalid()
    parts.append(raw[start:])
    return parts


def _parameter(raw: str, custom: bool = False, event: bool = False) -> Parameter:
    if not raw or raw.strip() != raw or '  ' in raw:
        _invalid('invalid_deploy_event' if event else 'invalid_format_key')
    components: Tuple[Parameter, ...] = ()
    if raw.startswith('('):
        depth, end = 0, -1
        for i, char in enumerate(raw):
            depth += (char == '(') - (char == ')')
            if depth == 0:
                end = i
                break
        if end <= 1 or custom:
            _invalid()
        components = _parameters(raw[1:end], event=event)
        base = '(' + ','.join(p.type for p in components) + ')'
        rest = raw[end + 1:]
    else:
        match = re.match(r'[A-Za-z_][A-Za-z0-9_]*', raw)
        if not match:
            _invalid()
        base = match.group()
        rest = raw[match.end():]
        if not _primitive(base):
            if base in ('uint', 'int', 'byte') or re.match(r'^(?:u?int|bytes)[0-9]+$', base) or not custom:
                raise SignatureError('noncanonical_solidity_type', 'Noncanonical Solidity type: ' + base)
    while rest.startswith('['):
        match = _ARRAY.match(rest)
        if not match:
            raise SignatureError('noncanonical_solidity_type', 'Invalid array type.')
        base += match.group()
        rest = rest[match.end():]
    words = rest.split(' ') if rest else []
    if words and words[0] == '':
        words.pop(0)
    else:
        if rest:
            _invalid()
    if event and words and words[0] == 'indexed':
        words.pop(0)
    if len(words) > 1 or (words and not _NAME.fullmatch(words[0])) or (custom and len(words) != 1):
        _invalid('invalid_deploy_event' if event else 'invalid_format_key')
    return Parameter(base, words[0] if words else None, components)


def _parameters(raw: str, custom: bool = False, event: bool = False) -> Tuple[Parameter, ...]:
    if not raw:
        return ()
    params = tuple(_parameter(part, custom, event) for part in _split(raw))
    names = [p.name for p in params if p.name is not None]
    if len(names) != len(set(names)):
        _invalid('duplicate_parameter_name')
    return params


def _all_named(params: Tuple[Parameter, ...]) -> bool:
    return all(p.name is not None and _all_named(p.components) for p in params)


def parse_solidity_function_key(raw: str) -> FunctionSignature:
    match = re.fullmatch(r'([A-Za-z_][A-Za-z0-9_]*)\((.*)\)', raw)
    if not match:
        _invalid()
    params = _parameters(match.group(2))
    canonical = match.group(1) + '(' + ','.join(p.type for p in params) + ')'
    return FunctionSignature(match.group(1), params, canonical, function_selector(canonical), _all_named(params))


def parse_solidity_event_signature(raw: str) -> FunctionSignature:
    match = re.fullmatch(r'([A-Za-z_][A-Za-z0-9_]*)\((.*)\)', raw)
    if not match:
        _invalid('invalid_deploy_event')
    try:
        params = _parameters(match.group(2), event=True)
    except SignatureError as exc:
        if exc.code == 'noncanonical_solidity_type':
            raise
        _invalid('invalid_deploy_event')
    canonical = match.group(1) + '(' + ','.join(p.type for p in params) + ')'
    return FunctionSignature(match.group(1), params, canonical, function_selector(canonical), _all_named(params))


def parse_eip712_encode_type(raw: str) -> EncodeType:
    structs: Dict[str, Tuple[Parameter, ...]] = {}
    position = 0
    while position < len(raw):
        match = re.match(r'([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\)', raw[position:])
        if not match or match.group(1) in structs or not match.group(2):
            _invalid()
        structs[match.group(1)] = _parameters(match.group(2), custom=True)
        position += match.end()
    names = list(structs)
    if not names:
        _invalid()
    if names[1:] != sorted(names[1:]):
        _invalid('eip712_encode_type_unsorted')
    visited = set()
    def visit(name: str) -> None:
        if name in visited:
            return
        visited.add(name)
        for param in structs[name]:
            base = param.type.split('[', 1)[0]
            if not _primitive(base):
                if base not in structs:
                    _invalid()
                visit(base)
    visit(names[0])
    if visited != set(names):
        _invalid()
    mandatory_done, mandatory_active = set(), set()
    def check_mandatory(name: str) -> None:
        if name in mandatory_active:
            _invalid('eip712_struct_cycle')
        if name in mandatory_done:
            return
        mandatory_active.add(name)
        for param in structs[name]:
            base = param.type.split('[', 1)[0]
            if not _primitive(base) and '[]' not in param.type:
                check_mandatory(base)
        mandatory_active.remove(name)
        mandatory_done.add(name)
    for name in names:
        check_mandatory(name)
    return EncodeType(names[0], structs, type_hash(raw))
