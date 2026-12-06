from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any, List, Optional, Tuple

from .model import Finding, FormatResult
from .paths import PathError, parse_erc7730_path
from .signatures import SignatureError, parse_solidity_function_key, parse_solidity_event_signature, parse_eip712_encode_type, _primitive


class DescriptorParseError(ValueError):
    pass


class Pairs(list):
    pass


@dataclass(frozen=True)
class LeafSchema:
    path: str
    array_dims: int
    sliceable: bool


@dataclass(frozen=True)
class _FieldProvenance:
    seen: Tuple[str, ...]
    children: Optional[Tuple['_FieldProvenance', ...]] = None

    def child(self, index: int) -> '_FieldProvenance':
        if self.children is not None and index < len(self.children):
            return self.children[index]
        return _FieldProvenance(self.seen)


_TRAILING_ARRAY = re.compile(r'\[(?:[1-9][0-9]*)?\]\Z')


def _split_outer_arrays(param_type: str) -> Tuple[str, int]:
    base = param_type
    dims = 0
    while True:
        match = _TRAILING_ARRAY.search(base)
        if not match:
            return base, dims
        base = base[:match.start()]
        dims += 1


def _is_multi_selector(segment: str) -> bool:
    return segment == '[]' or (segment.startswith('[') and ':' in segment)


def _match_leaf(normalized: str, leaf: LeafSchema) -> Optional[bool]:
    p_segs = normalized.split('.')
    l_segs = leaf.path.split('.')
    for ps, ls in zip(p_segs, l_segs):
        if ls == '[]':
            if not ps.startswith('['):
                return None
        elif ps != ls:
            return None
    if len(p_segs) < len(l_segs):
        is_array = l_segs[len(p_segs)] == '[]' or any(_is_multi_selector(seg) for seg in p_segs)
        return is_array
    if len(p_segs) == len(l_segs):
        is_array = leaf.array_dims > 0 or any(_is_multi_selector(seg) for seg in p_segs)
        return is_array
    extra = p_segs[len(l_segs):]
    if not all(seg.startswith('[') for seg in extra):
        return None
    max_extra = leaf.array_dims + (1 if leaf.sliceable else 0)
    if len(extra) > max_extra:
        return None
    remaining_arrays = leaf.array_dims - len(extra)
    array_prefix = p_segs[:len(l_segs) + min(len(extra), leaf.array_dims)]
    is_array = remaining_arrays > 0 or any(_is_multi_selector(seg) for seg in array_prefix)
    return is_array


def _covers_leaf(normalized: str, leaf: LeafSchema) -> bool:
    if _match_leaf(normalized, leaf) is None:
        return False
    p_segs = normalized.split('.')
    l_segs = leaf.path.split('.')
    for idx, ps in enumerate(p_segs):
        if idx < len(l_segs):
            if l_segs[idx] == '[]' and ps not in ('[]', '[:]'):
                return False
        elif ps.startswith('[') and ps not in ('[]', '[:]'):
            return False
    return True


def _reject_constant(token: str) -> Any:
    raise DescriptorParseError('Non-standard JSON constant: ' + token)


def parse_json(data):
    if isinstance(data, (bytes, bytearray)):
        try:
            text = bytes(data).decode('utf-8')
        except UnicodeDecodeError as exc:
            raise DescriptorParseError(str(exc)) from exc
    elif isinstance(data, str):
        try:
            data.encode('utf-8')
        except UnicodeEncodeError as exc:
            raise DescriptorParseError(str(exc)) from exc
        text = data
    else:
        raise DescriptorParseError('Expected UTF-8 bytes or string.')
    try:
        value = json.loads(text, object_pairs_hook=Pairs, parse_constant=_reject_constant)
    except ValueError as exc:
        raise DescriptorParseError(str(exc)) from exc
    duplicates = []
    def convert(node, path):
        if isinstance(node, Pairs):
            result = {}
            for key, val in node:
                pointer = path + '/' + key.replace('~', '~0').replace('/', '~1')
                if key in result:
                    duplicates.append(pointer)
                result[key] = convert(val, pointer)
            return result
        if isinstance(node, list):
            return [convert(v, path + '/' + str(i)) for i, v in enumerate(node)]
        return node
    return convert(value, ''), duplicates


def _same_path(left, right):
    try:
        return parse_erc7730_path(left).normalized() == parse_erc7730_path(right).normalized()
    except PathError:
        return False


def _merge(base, override):
    if isinstance(base, dict) and isinstance(override, dict):
        result = dict(base)
        for key, val in override.items():
            if key == 'fields' and isinstance(val, list) and isinstance(result.get(key), list):
                fields = list(result[key])
                for field in val:
                    match = next((i for i, old in enumerate(fields) if isinstance(old, dict) and isinstance(field, dict) and field.get('path') is not None and _same_path(old.get('path'), field['path'])), None)
                    if match is None:
                        fields.append(field)
                    else:
                        fields[match] = _merge(fields[match], field)
                result[key] = fields
            else:
                result[key] = _merge(result[key], val) if key in result else val
        return result
    return override


def _merge_with_provenance(
    base: Any,
    base_prov: _FieldProvenance,
    override: Any,
    override_prov: _FieldProvenance,
) -> Tuple[Any, _FieldProvenance]:
    if not (isinstance(base, dict) and isinstance(override, dict)):
        return override, override_prov
    result = dict(base)
    merged_children: Optional[Tuple[_FieldProvenance, ...]] = None
    for key, val in override.items():
        if key == 'fields' and isinstance(val, list) and isinstance(result.get(key), list):
            fields = list(result[key])
            child_provs = [base_prov.child(i) for i in range(len(fields))]
            for idx, field in enumerate(val):
                field_prov = override_prov.child(idx)
                match = next((i for i, old in enumerate(fields) if isinstance(old, dict) and isinstance(field, dict) and field.get('path') is not None and _same_path(old.get('path'), field['path'])), None)
                if match is None:
                    fields.append(field)
                    child_provs.append(field_prov)
                else:
                    merged_child, merged_child_prov = _merge_with_provenance(fields[match], child_provs[match], field, field_prov)
                    fields[match] = merged_child
                    child_provs[match] = merged_child_prov
            result[key] = fields
            merged_children = tuple(child_provs)
        else:
            result[key] = _merge(result[key], val) if key in result else val
    if merged_children is None and isinstance(result.get('fields'), list):
        src_prov = override_prov if 'fields' in override else base_prov
        merged_children = tuple(src_prov.child(i) for i in range(len(result['fields'])))
    if '$ref' in override:
        merged_seen = override_prov.seen
    elif '$ref' in base:
        merged_seen = base_prov.seen
    else:
        merged_seen = override_prov.seen
    return result, _FieldProvenance(merged_seen, merged_children)


class Validator:
    def __init__(self, include_dir=None, resolve_realpath=os.path.realpath):
        self.include_dir = include_dir
        self.resolve_realpath = resolve_realpath
        self.findings = []
        self.formats = []
        self.schema_version = None
        self.schema_status = 'missing'
        self.context_kind = None
        self.doc = {}

    def add(self, code, path, message=None, severity='error'):
        self.findings.append(Finding(severity, code, path, message or code.replace('_', ' ')))

    def load_includes(self, doc, stack=()):
        if not isinstance(doc, dict) or 'includes' not in doc:
            return doc
        name = doc['includes']
        if not isinstance(name, str) or not name or re.match(r'^[A-Za-z][A-Za-z0-9+.-]*:', name) or name.startswith('/') or '\\' in name or '\0' in name or '..' in name.split('/'):
            self.add('invalid_include_path', '/includes'); return doc
        if self.include_dir is None:
            self.add('include_not_merged', '/includes', "Descriptor declares 'includes' but no '--include-dir' was provided; included definitions and formats cannot be audited."); return doc
        root = self.resolve_realpath(self.include_dir)
        target = self.resolve_realpath(os.path.join(root, name))
        if not target.startswith(root.rstrip(os.sep) + os.sep):
            self.add('include_path_escape', '/includes'); return doc
        if target in stack:
            self.add('include_cycle', '/includes'); return doc
        try:
            with open(target, 'rb') as handle:
                base, duplicates = parse_json(handle.read())
        except OSError:
            self.add('include_not_found', '/includes'); return doc
        except DescriptorParseError:
            self.add('invalid_include_path', '/includes'); return doc
        for pointer in duplicates:
            self.add('duplicate_json_key', '/includes' + pointer)
        if isinstance(base, dict) and re.search(r'erc7730-v1(?:\.0\.0)?\.schema\.json$', str(base.get('$schema', ''))):
            self.add('deprecated_schema_v1', '/includes/$schema')
        base = self.load_includes(base, stack + (target,))
        return _merge(base, doc)

    def path(self, raw, pointer, prefix=None, leaves=None):
        try:
            normalized = parse_erc7730_path(raw).normalized(prefix)
        except PathError as exc:
            message = str(exc)
            if exc.code == 'path_missing_dot_bracket': message = "Path '%s' omits mandatory dot notation before '[' (use '.[')." % raw
            elif exc.code == 'path_stepped_slice': message = "Path '%s' uses a stepped slice '[start:end:step]', which ERC-7730 forbids." % raw
            self.add(exc.code, pointer, message); return None
        if leaves is not None and normalized.startswith('#.'):
            if not any(_match_leaf(normalized, leaf) is not None for leaf in leaves):
                self.add('unknown_field_path', pointer)
        return normalized

    def _is_array_target(self, normalized: Optional[str], leaves: Optional[List[LeafSchema]]) -> bool:
        if not normalized or not normalized.startswith('#.'):
            return False
        if leaves is None:
            return any(_is_multi_selector(seg) for seg in normalized.split('.'))
        return any(_match_leaf(normalized, leaf) is True for leaf in leaves)

    def schema(self, doc):
        raw = doc.get('$schema')
        if raw is None:
            self.add('missing_schema', '/$schema'); return
        m = re.fullmatch(r'(?:https://[^\s]+/|(?:[A-Za-z0-9_.-]+/)*)?erc7730-v([0-9]+)(?:\.([0-9]+)\.([0-9]+)(?:-(next|rc\.[0-9]+))?)?\.schema\.json', raw) if isinstance(raw, str) else None
        if not m:
            self.schema_status = 'unknown'; self.add('unknown_schema_version', '/$schema'); return
        major, minor, patch, pre = m.groups()
        self.schema_version = major + ('.' + minor + '.' + patch if minor is not None else '') + ('-' + pre if pre else '')
        if pre:
            self.schema_status = 'prerelease'; self.add('prerelease_schema', '/$schema', severity='warning')
        elif major == '1':
            self.schema_status = 'deprecated'; self.add('deprecated_schema_v1', '/$schema', "ERC-7730 v1 schema (" + self.schema_version + ") is deprecated; migrate to erc7730-v2.schema.json.")
        elif major == '2' and minor == '0' and patch == '0':
            self.schema_status = 'superseded'; self.add('superseded_schema_v2_0', '/$schema', severity='warning')
        elif major == '2': self.schema_status = 'active'
        else:
            self.schema_status = 'unsupported'; self.add('unsupported_schema_major', '/$schema')

    def deployments(self, entries, pointer):
        if not isinstance(entries, list):
            self.add('invalid_deployment', pointer); return False
        valid = False; seen = set()
        for i, entry in enumerate(entries):
            if not isinstance(entry, dict) or type(entry.get('chainId')) is not int or entry['chainId'] <= 0 or not isinstance(entry.get('address'), str) or not re.fullmatch(r'0x[0-9a-fA-F]{40}', entry['address']):
                self.add('invalid_deployment', pointer + '/' + str(i)); continue
            valid = True; pair = (entry['chainId'], entry['address'].lower())
            if pair in seen: self.add('duplicate_deployment', pointer + '/' + str(i), severity='warning')
            seen.add(pair)
        return valid

    def context(self, doc):
        context = doc.get('context', {})
        if not isinstance(context, dict): context = {}
        for key in context.keys() - {'$id', 'contract', 'eip712'}: self.add('unknown_context_key', '/context/' + key)
        kinds = [k for k in ('contract', 'eip712') if k in context]
        if not kinds: self.add('context_missing_binding_type', '/context'); return
        if len(kinds) > 1: self.add('context_ambiguous_binding_type', '/context'); return
        self.context_kind = kinds[0]; obj = context[kinds[0]]; pointer = '/context/' + kinds[0]
        if not isinstance(obj, dict): obj = {}
        allowed = {'deployments', 'factory', 'abi'} if self.context_kind == 'contract' else {'domain', 'deployments', 'domainSeparator', 'schemas'}
        for key in obj.keys() - allowed: self.add('unknown_context_key', pointer + '/' + key)
        valid = self.deployments(obj['deployments'], pointer + '/deployments') if 'deployments' in obj else False
        if self.context_kind == 'contract':
            if 'abi' in obj: self.add('deprecated_contract_abi', pointer + '/abi', "'context.contract.abi' is deprecated in ERC-7730 v2; use 'display.formats' keys.")
            if 'factory' in obj:
                factory = obj['factory']; factory_valid = isinstance(factory, dict)
                if factory_valid:
                    try: parse_solidity_event_signature(factory.get('deployEvent', ''))
                    except (SignatureError, TypeError): self.add('invalid_deploy_event', pointer + '/factory/deployEvent'); factory_valid = False
                    factory_valid = self.deployments(factory.get('deployments'), pointer + '/factory/deployments') and factory_valid
                else: self.add('invalid_deploy_event', pointer + '/factory')
                valid = valid or factory_valid
        else:
            if 'schemas' in obj: self.add('deprecated_eip712_schemas', pointer + '/schemas')
            if 'domain' in obj:
                domain = obj['domain']; ok = isinstance(domain, dict) and bool(domain)
                if ok:
                    ok = set(domain.keys()) <= {'name', 'version', 'chainId', 'verifyingContract', 'salt'}
                    for key in ('name', 'version'):
                        if key in domain: ok = ok and isinstance(domain[key], str) and bool(domain[key])
                    if 'chainId' in domain: ok = ok and type(domain['chainId']) is int and domain['chainId'] > 0
                    for key, n in [('verifyingContract', 40), ('salt', 64)]:
                        if key in domain: ok = ok and isinstance(domain[key], str) and re.fullmatch(r'0x[0-9a-fA-F]{%d}' % n, domain[key]) is not None
                if not ok: self.add('invalid_eip712_domain', pointer + '/domain')
                valid = valid or bool(ok)
            if 'domainSeparator' in obj:
                sep = obj['domainSeparator']; ok = isinstance(sep, str) and re.fullmatch(r'0x[0-9a-fA-F]{64}', sep)
                if not ok: self.add('invalid_domain_separator', pointer + '/domainSeparator')
                valid = valid or bool(ok)
        if not valid: self.add('context_unbound', pointer)

    def _resolve_field(self, field, pointer, prov=None, report_dangling=True):
        if prov is None:
            prov = _FieldProvenance(())
        if not isinstance(field, dict): return {}, prov
        ref = field.get('$ref')
        if ref is None: return field, prov
        prefix = '$.display.definitions.'
        display = self.doc.get('display', {})
        defs = display.get('definitions', {}) if isinstance(display, dict) else {}
        name = ref[len(prefix):] if isinstance(ref, str) and ref.startswith(prefix) else None
        if name in prov.seen: self.add('ref_cycle', pointer + '/$ref'); return field, prov
        if not isinstance(defs, dict) or not isinstance(defs.get(name), dict):
            if report_dangling:
                self.add('ref_dangling', pointer + '/$ref', "Field $ref '%s' does not resolve to an object in display.definitions." % ref)
            return field, prov
        base, base_prov = self._resolve_field(defs[name], pointer, _FieldProvenance(prov.seen + (name,)), report_dangling=report_dangling)
        return _merge_with_provenance(base, base_prov, field, prov)

    def resolve_field(self, field, pointer, seen=()):
        return self._resolve_field(field, pointer, _FieldProvenance(tuple(seen)))[0]

    def _check_definition_group_cycles(self, entries, pointer, prov):
        if not isinstance(entries, list):
            return
        for i, entry in enumerate(entries):
            if not isinstance(entry, dict):
                continue
            p = pointer + '/' + str(i)
            resolved, next_prov = self._resolve_field(entry, p, prov.child(i), report_dangling=False)
            if isinstance(resolved.get('fields'), list):
                self._check_definition_group_cycles(resolved['fields'], p + '/fields', next_prov)

    def params(self, fmt, params, pointer, prefix, leaves):
        metadata = self.doc.get('metadata', {})
        if not isinstance(metadata, dict): metadata = {}
        allowed = {'raw': '', 'duration': '', 'chainId': '', 'amount': 'threshold message', 'tokenAmount': 'token tokenPath chainId chainIdPath nativeCurrencyAddress threshold message', 'nftName': 'collection collectionPath', 'date': 'encoding', 'unit': 'base decimals prefix', 'enum': '$ref', 'calldata': 'callee calleePath selector selectorPath chainId chainIdPath amount amountPath spender spenderPath', 'addressName': 'types sources senderAddress', 'interoperableAddressName': 'types sources senderAddress', 'tokenTicker': 'chainId chainIdPath'}
        if not isinstance(fmt, str) or fmt not in allowed: self.add('unknown_format', pointer.rsplit('/', 1)[0] + '/format'); return
        if not isinstance(params, dict): self.add('invalid_format_param', pointer); return
        for key, val in params.items():
            p = pointer + '/' + key
            if key not in allowed[fmt].split(): self.add('invalid_format_param', p)
            if key.endswith('Path'): self.path(val, p, prefix, leaves)
            if isinstance(val, str) and val.startswith('$.metadata.constants.'):
                if val[21:] not in (metadata.get('constants') if isinstance(metadata.get('constants'), dict) else {}): self.add('ref_dangling', p)
            if isinstance(val, dict) and 'map' in val:
                ref = val.get('map'); maps = (metadata.get('maps') if isinstance(metadata.get('maps'), dict) else {})
                if not isinstance(ref, str) or not ref.startswith('$.metadata.maps.') or ref[16:] not in maps: self.add('ref_dangling', p + '/map')
                self.path(val.get('keyPath'), p + '/keyPath', prefix, leaves)
        pairs = {'tokenAmount': ['token', 'chainId'], 'nftName': ['collection'], 'calldata': ['callee', 'selector', 'chainId', 'amount', 'spender'], 'tokenTicker': ['chainId']}
        for key in pairs.get(fmt, []):
            if key in params and key + 'Path' in params: self.add('param_mutual_exclusion', pointer, "Format '%s' allows at most one of '%s' and '%sPath'." % (fmt, key, key))
        for key in {'nftName': ['collection'], 'calldata': ['callee']}.get(fmt, []):
            if key not in params and key + 'Path' not in params: self.add('missing_required_param', pointer)
        for key in {'date': ['encoding'], 'unit': ['base'], 'enum': ['$ref']}.get(fmt, []):
            if key not in params: self.add('missing_required_param', pointer + '/' + key)
        if fmt == 'date' and 'encoding' in params and params['encoding'] not in ('timestamp', 'blockheight'): self.add('invalid_format_param', pointer + '/encoding', "Invalid date encoding '%s'; expected 'timestamp' or 'blockheight'." % params['encoding'])
        if fmt == 'unit':
            for key, valid in [('base', isinstance(params.get('base'), str) and bool(params.get('base'))), ('decimals', type(params.get('decimals')) is int and params.get('decimals', -1) >= 0), ('prefix', type(params.get('prefix')) is bool)]:
                if key in params and not valid: self.add('invalid_format_param', pointer + '/' + key)
        if fmt == 'enum' and '$ref' in params:
            ref = params['$ref']; enums = (metadata.get('enums') if isinstance(metadata.get('enums'), dict) else {})
            if not isinstance(ref, str) or not ref.startswith('$.metadata.enums.') or ref[17:] not in enums: self.add('ref_dangling', pointer + '/$ref')
        for key in ('types', 'sources'):
            if key in params:
                val = params[key]
                if not isinstance(val, list) or not val or any(not isinstance(x, str) or not x or (key == 'types' and x not in ('wallet', 'eoa', 'contract', 'token', 'collection')) for x in val): self.add('invalid_format_param', pointer + '/' + key)

    def fields(self, entries, pointer, leaves, prefix=None, paths=None, prov=None):
        if paths is None: paths = {}
        if prov is None: prov = _FieldProvenance(())
        if not isinstance(entries, list) or not entries:
            self.add('invalid_fields', pointer); return paths
        for i, original in enumerate(entries):
            p = pointer + '/' + str(i)
            if not isinstance(original, dict): self.add('invalid_field_target', p); continue
            field, next_prov = self._resolve_field(original, p, prov.child(i))
            if 'fields' in field:
                for key in field.keys() - {'$id', 'path', 'label', 'iteration', 'fields', '$ref'}: self.add('unknown_field_key', p + '/' + key)
                if 'iteration' in field and field['iteration'] not in ('sequential', 'bundled'): self.add('invalid_group_iteration', p + '/iteration')
                group = self.path(field['path'], p + '/path', prefix, leaves) if 'path' in field else prefix
                self.fields(field['fields'], p + '/fields', leaves, group, paths, next_prov); continue
            for key in field.keys() - {'$id', 'path', 'value', 'label', 'format', 'params', 'visible', 'separator', 'encryption', '$ref'}: self.add('unknown_field_key', p + '/' + key)
            if ('path' in field) == ('value' in field): self.add('invalid_field_target', p)
            norm_path = None
            if 'path' in field:
                norm_path = self.path(field['path'], p + '/path', prefix, leaves)
                if norm_path: paths[norm_path] = field.get('visible', 'always')
            visible = field.get('visible', 'always')
            valid = isinstance(visible, str) and visible in ('never', 'always', 'optional')
            if isinstance(visible, dict): valid = len(visible) == 1 and next(iter(visible), None) in ('ifNotIn', 'mustMatch') and isinstance(next(iter(visible.values()), None), list) and bool(next(iter(visible.values()), None))
            if not valid: self.add('invalid_visible', p + '/visible')
            hidden = visible == 'never' or isinstance(visible, dict) and 'mustMatch' in visible
            if not hidden and not field.get('label'): self.add('missing_required_param', p + '/label')
            if not hidden and not field.get('format'): self.add('missing_required_param', p + '/format')
            if 'format' in field: self.params(field['format'], field.get('params', {}), p + '/params', prefix, leaves)
            if 'encryption' in field:
                enc = field['encryption']
                if not isinstance(enc, dict) or bool(enc.keys() - {'scheme', 'plaintextType', 'fallbackLabel'}) or not isinstance(enc.get('scheme'), str) or not enc.get('scheme') or not isinstance(enc.get('plaintextType'), str) or not _primitive(enc['plaintextType']): self.add('invalid_encryption', p + '/encryption')
                elif enc['scheme'] != 'fhevm': self.add('unknown_encryption_scheme', p + '/encryption/scheme', severity='warning')
            if 'separator' in field:
                value = field['separator']; remainder = re.sub(r'\{\{|\}\}|\{index\}', '', value) if isinstance(value, str) else '{'
                if '{' in remainder or '}' in remainder: self.add('invalid_separator', p + '/separator')
                elif ('path' not in field or norm_path is not None) and not self._is_array_target(norm_path, leaves): self.add('separator_non_array', p + '/separator', severity='warning')
        return paths

    def audit_format(self, key, obj, pointer, seen_sigs, seen_selectors):
        selector_only = self.context_kind != 'eip712' and isinstance(key, str) and re.fullmatch(r'0x[0-9a-fA-F]{8}', key) is not None
        leaf_schemas: List[LeafSchema] = []
        schema_leaves: Optional[List[LeafSchema]] = leaf_schemas
        if selector_only:
            canonical = None
            selector = key.lower()
            hash_value = None
            if selector in seen_selectors:
                self.add('selector_collision', pointer)
            else:
                seen_selectors[selector] = selector
            self.add('selector_only_format_key', pointer, "Format key '%s' is a 4-byte selector without a Solidity signature; parameter coverage cannot be audited." % key, severity='warning')
            schema_leaves = None
        else:
            try:
                parsed = parse_eip712_encode_type(key) if self.context_kind == 'eip712' else parse_solidity_function_key(key)
            except (SignatureError, TypeError) as exc:
                self.add(getattr(exc, 'code', 'invalid_format_key'), pointer); return
            def expand(params, prefix, structs=None, active=()):
                for idx, param in enumerate(params):
                    seg = param.name if param.name is not None else '[%d]' % idx
                    path = prefix + '.' + seg
                    base, dims = _split_outer_arrays(param.type)
                    if param.components:
                        if dims: path += '.[]' * dims
                        expand(param.components, path, structs, active)
                    elif structs and base in structs:
                        if base in active:
                            leaf_schemas.append(LeafSchema(path, dims, False))
                        else:
                            if dims: path += '.[]' * dims
                            expand(structs[base], path, structs, active + (base,))
                    else:
                        leaf_schemas.append(LeafSchema(path, dims, base in ('bytes', 'string')))
            if self.context_kind == 'eip712':
                expand(parsed.structs[parsed.primary], '#', parsed.structs, (parsed.primary,)); canonical = None; selector = None; hash_value = parsed.type_hash
            else:
                canonical = parsed.canonical_signature; selector = parsed.selector; hash_value = None
                if canonical in seen_sigs: self.add('duplicate_function_signature', pointer)
                if selector in seen_selectors and seen_selectors[selector] != canonical: self.add('selector_collision', pointer)
                seen_sigs.add(canonical); seen_selectors[selector] = canonical
                if not parsed.all_named:
                    self.add('unnamed_function_parameters', pointer, severity='warning')
                expand(parsed.parameters, '#')
        if not isinstance(obj, dict): obj = {}
        paths = self.fields(obj.get('fields', []), pointer + '/fields', schema_leaves)
        excluded = []
        for name in ('excluded', 'required'):
            if name in obj:
                self.add('deprecated_format_visibility_list', pointer + '/' + name, severity='warning')
                if isinstance(obj[name], list):
                    for i, value in enumerate(obj[name]):
                        path = self.path(value, pointer + '/' + name + '/' + str(i), None, schema_leaves)
                        if path and name == 'excluded': excluded.append(path)
        leaves = [leaf.path for leaf in leaf_schemas]
        covered_set = list(paths) + excluded
        done = [leaf.path for leaf in leaf_schemas if any(_covers_leaf(path, leaf) for path in covered_set)]
        missing = [leaf for leaf in leaves if leaf not in done]
        for leaf in missing: self.add('uncovered_parameter', pointer, "Parameter '%s' in '%s' is neither formatted in 'fields' nor explicitly excluded (blind-signing coverage gap)." % (leaf, key))
        intent = obj.get('intent')
        if not ((isinstance(intent, str) and intent.strip()) or (isinstance(intent, dict) and intent and all(isinstance(k, str) and isinstance(v, str) and v.strip() for k, v in intent.items()))): self.add('missing_fallback_intent', pointer + '/intent', "Required fallback 'intent' must be a non-empty string or non-empty flat string map.")
        if 'interpolatedIntent' in obj:
            text = obj['interpolatedIntent']; tokens = []; syntax = not isinstance(text, str) or not text
            if not syntax:
                i = 0
                while i < len(text):
                    if text[i:i+2] in ('{{', '}}'): i += 2; continue
                    if text[i] == '}': syntax = True; break
                    if text[i] == '{':
                        end = text.find('}', i + 1)
                        if end < 0 or end == i + 1 or '{' in text[i+1:end]: syntax = True; break
                        tokens.append(text[i+1:end]); i = end + 1; continue
                    i += 1
            if syntax: self.add('interpolated_intent_syntax', pointer + '/interpolatedIntent')
            else:
                for token in tokens:
                    path = self.path(token, pointer + '/interpolatedIntent')
                    if path and path not in paths: self.add('interpolated_intent_missing_field', pointer + '/interpolatedIntent', "Interpolated placeholder '{%s}' (%s) has no matching field specification in 'fields'." % (token, path))
                    elif path and paths[path] != 'always': self.add('interpolated_intent_non_always_field', pointer + '/interpolatedIntent', "Interpolated placeholder '{%s}' references field with visibility '%s'; must be 'always'." % (token, paths[path]))
        self.formats.append(FormatResult(key, self.context_kind, canonical, selector, hash_value, leaves, done, missing))

    def validate(self, document, duplicates=()):
        for pointer in duplicates: self.add('duplicate_json_key', pointer)
        if not isinstance(document, dict): self.add('root_not_object', ''); return self
        document = self.load_includes(document); self.doc = document
        for key in document.keys() - {'$schema', 'includes', 'context', 'metadata', 'display'}: self.add('unknown_top_level_key', '/' + key)
        self.schema(document); self.context(document)
        metadata = document.get('metadata', {})
        if not isinstance(metadata, dict): metadata = {}
        for key in metadata.keys() - {'owner', 'contractName', 'info', 'token', 'constants', 'maps', 'enums'}: self.add('unknown_metadata_key', '/metadata/' + key)
        token = metadata.get('token')
        if token is not None and (not isinstance(token, dict) or not isinstance(token.get('name'), str) or not token.get('name') or not isinstance(token.get('ticker'), str) or not token.get('ticker') or type(token.get('decimals')) is not int or token.get('decimals', -1) < 0): self.add('invalid_metadata_token', '/metadata/token')
        for name in ('constants', 'maps', 'enums'):
            value = metadata.get(name, {})
            if not isinstance(value, dict): self.add('invalid_metadata_' + name, '/metadata/' + name); continue
            if name == 'enums':
                for key, entry in value.items():
                    if not isinstance(entry, dict) or not entry or not all(isinstance(k, str) and isinstance(v, str) for k, v in entry.items()): self.add('invalid_metadata_enum', '/metadata/enums/' + key)
            if name == 'maps':
                for key, entry in value.items():
                    if not isinstance(entry, dict) or not isinstance(entry.get('values'), dict) or not entry['values']: self.add('invalid_metadata_map', '/metadata/maps/' + key)
        if 'token' in metadata and self.context_kind == 'eip712': self.add('metadata_token_on_eip712', '/metadata/token', severity='warning')
        display = document.get('display')
        if not isinstance(display, dict):
            self.add('missing_display_formats', '/display', "Descriptor 'display' must be an object containing a non-empty 'formats' mapping.")
        else:
            definitions = display.get('definitions', {})
            if isinstance(definitions, dict):
                for name, definition in definitions.items():
                    if isinstance(definition, dict):
                        prov = _FieldProvenance((name,))
                        resolved, resolved_prov = self._resolve_field(definition, '/display/definitions/' + name, prov) if '$ref' in definition else (definition, prov)
                        if isinstance(resolved.get('fields'), list):
                            self._check_definition_group_cycles(resolved['fields'], '/display/definitions/' + name + '/fields', resolved_prov)
            formats = display.get('formats')
            if not isinstance(formats, dict) or not formats:
                self.add('missing_display_formats', '/display/formats', "Descriptor 'display.formats' must be a non-empty object.")
            else:
                signatures = set(); selectors = {}
                for key, obj in formats.items(): self.audit_format(key, obj, '/display/formats/' + key.replace('~', '~0').replace('/', '~1'), signatures, selectors)
        self.findings.sort(key=lambda x: (0 if x.severity == 'error' else 1, x.path, x.code, x.message))
        return self


def validate_descriptor(document, include_dir=None, resolve_realpath=os.path.realpath, duplicates=()):
    return Validator(include_dir, resolve_realpath).validate(document, duplicates)
