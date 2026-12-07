from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import os
import sys

from .validator import DescriptorParseError, parse_json, validate_descriptor


def main(argv=None, stdin=None):
    parser = argparse.ArgumentParser(description='Audit offline ERC-7730 descriptors.')
    parser.add_argument('file')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--strict', action='store_true')
    parser.add_argument('--include-dir')
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code
    if args.include_dir and not os.path.isdir(args.include_dir):
        parser.print_usage(sys.stderr); return 2
    try:
        if args.file == '-':
            stream = stdin if stdin is not None else (sys.stdin.buffer if hasattr(sys.stdin, 'buffer') else sys.stdin)
            data = stream.read()
        else:
            with open(args.file, 'rb') as handle: data = handle.read()
        document, duplicates = parse_json(data)
    except (OSError, DescriptorParseError) as exc:
        print(str(exc), file=sys.stderr); return 2
    result = validate_descriptor(document, args.include_dir, duplicates=duplicates)
    errors = sum(f.severity == 'error' for f in result.findings)
    warnings = sum(f.severity == 'warning' for f in result.findings)
    exit_code = int(bool(errors or (args.strict and warnings)))
    output = {'source': args.file, 'status': 'fail' if exit_code else 'pass', 'exit_code': exit_code, 'strict': args.strict, 'schema_version': result.schema_version, 'schema_status': result.schema_status, 'context_kind': result.context_kind, 'error_count': errors, 'warning_count': warnings, 'formats': [f.to_dict() for f in result.formats], 'findings': [asdict(f) for f in result.findings]}
    if args.json: print(json.dumps(output, indent=2))
    else:
        print('STATUS: %s | source=%s | context=%s | schema=%s (%s) | errors=%d | warnings=%d' % (output['status'].upper(), args.file, result.context_kind, result.schema_version, result.schema_status, errors, warnings))
        for f in result.formats:
            if f.type_hash:
                identity = 'typeHash=' + f.type_hash
            elif f.canonical_signature:
                identity = 'selector=' + f.selector + ' sig=' + f.canonical_signature
            else:
                identity = 'selector=' + f.selector
            print('FORMAT: %s | %s | coverage=%d/%d' % (f.key, identity, len(f.covered_parameters), len(f.named_parameters)))
        for f in result.findings: print('%s [%s] %s: %s' % (f.severity.upper(), f.code, f.path, f.message))
    return exit_code


if __name__ == '__main__':
    raise SystemExit(main())
