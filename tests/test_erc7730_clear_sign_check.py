from __future__ import annotations

import unittest

from erc7730_clear_sign_check.keccak import function_selector, keccak256, type_hash
from erc7730_clear_sign_check.paths import PathError, parse_erc7730_path


class CoreTests(unittest.TestCase):
    def test_keccak256_empty_and_known_selectors_and_typehash(self):
        self.assertEqual(keccak256(b'').hex(), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
        self.assertEqual(function_selector('transfer(address,uint256)'), '0xa9059cbb')
        self.assertEqual(function_selector('approve(address,uint256)'), '0x095ea7b3')
        self.assertEqual(function_selector('burn(uint256)'), '0x42966c68')
        self.assertEqual(function_selector('collate_propagate_storage(bytes16)'), '0x42966c68')
        self.assertEqual(type_hash('Mail(Person from,Person to,string contents)Person(string name,address wallet)'), '0xa0cedeb2dc280ba39b857546d74f5549c3a1d7bdc2dd96bf881f76108e23dac2')
        # Multi-block input (146 bytes > 136-byte Keccak-256 sponge rate).
        permit_batch = 'PermitBatch(PermitDetails[] details,address spender,uint256 sigDeadline)PermitDetails(address token,uint160 amount,uint48 expiration,uint48 nonce)'
        self.assertGreater(len(permit_batch.encode('utf-8')), 136)
        self.assertEqual(type_hash(permit_batch), '0xaf1b0d30d2cab0380e68f0689007e3254993c596f2fdd0aaa7f4d04f79440863')

    def test_path_parser_valid_forms_and_normalization(self):
        for raw, expected in [
            ('#.details.[]', '#.details.[]'),
            ('$.a.[-1]', '$.a.[-1]'),
            ('@.from', '@.from'),
            ('@.to', '@.to'),
            ('@.value', '@.value'),
            ('@.chainId', '@.chainId'),
            ('to', '#.to'),
            ('array.[0]', '#.array.[0]'),
            ('array.[-1]', '#.array.[-1]'),
            ('#.params.path.[:20]', '#.params.path.[:20]'),
            ('#.params.path.[-20:]', '#.params.path.[-20:]'),
            ('#.params.path.[0:20]', '#.params.path.[0:20]'),
        ]:
            with self.subTest(raw=raw):
                self.assertEqual(parse_erc7730_path(raw).normalized(), expected)
        self.assertEqual(parse_erc7730_path('amount').normalized('#.details.[]'), '#.details.[].amount')

    def test_path_parser_rejects_all_forbidden_constructs(self):
        cases = {
            'array[0]': 'path_missing_dot_bracket',
            '#.a.[0:20:2]': 'path_stepped_slice',
            '#.a.[:20:]': 'path_stepped_slice',
            '#.a.[?@.a==1]': 'path_filter_forbidden',
            '#..a': 'path_descendant_forbidden',
            '@.gas': 'path_invalid_container_key',
            '@.to.foo': 'path_invalid_container_key',
            '': 'path_invalid_syntax',
            ' a': 'path_invalid_syntax',
            '#': 'path_invalid_syntax',
            '$': 'path_invalid_syntax',
            '@': 'path_invalid_syntax',
            '#foo': 'path_invalid_syntax',
            '#.a.': 'path_invalid_syntax',
            '[+1]': 'path_invalid_syntax',
        }
        for raw, code in cases.items():
            with self.subTest(raw=raw):
                with self.assertRaises(PathError) as caught:
                    parse_erc7730_path(raw)
                self.assertEqual(caught.exception.code, code)
        for raw, code in [('#..a[?x]', 'path_descendant_forbidden'), ('#.a[?x].[0:2:3]', 'path_filter_forbidden'), ('#.a[0:2:3]', 'path_stepped_slice')]:
            with self.assertRaises(PathError) as caught: parse_erc7730_path(raw)
            self.assertEqual(caught.exception.code, code)

class SignatureTests(unittest.TestCase):
    def test_solidity_key_canonical_types_duplicates_and_selector_collision(self):
        import json
        from erc7730_clear_sign_check.signatures import SignatureError, parse_solidity_function_key, parse_solidity_event_signature, parse_eip712_encode_type
        from erc7730_clear_sign_check.validator import validate_descriptor
        parsed = parse_solidity_function_key('transfer(address to,uint256 value)')
        self.assertEqual(parsed.canonical_signature, 'transfer(address,uint256)')
        self.assertEqual(parsed.selector, '0xa9059cbb')
        self.assertTrue(parse_solidity_function_key('pause()').all_named)
        self.assertFalse(parse_solidity_function_key('withdraw(uint256)').all_named)
        self.assertEqual(parse_solidity_function_key('f((address owner,(uint256 amount,bytes32 note) details) order)').canonical_signature, 'f((address,(uint256,bytes32)))')
        self.assertEqual(parse_solidity_event_signature('Deployed(address indexed instance,uint256 salt)').canonical_signature, 'Deployed(address,uint256)')
        for parser, signature in [(parse_solidity_function_key, 'f(uint08 x)'), (parse_solidity_function_key, 'f(bytes01 x)'), (parse_solidity_function_key, 'f(int008 x)'), (parse_solidity_event_signature, 'E(uint08 indexed x)'), (parse_solidity_event_signature, 'E(bytes01 indexed x)'), (parse_eip712_encode_type, 'A(uint08 x)'), (parse_eip712_encode_type, 'A(bytes01 x)')]:
            with self.subTest(signature=signature), self.assertRaises(SignatureError) as caught:
                parser(signature)
            self.assertEqual(caught.exception.code, 'noncanonical_solidity_type')
        with self.assertRaises(SignatureError) as caught:
            parse_solidity_event_signature('E(address indexed x, uint256 y)')
        self.assertEqual(caught.exception.code, 'invalid_deploy_event')
        for key in ('f(uint8 x)', 'f(int256 x)', 'f(bytes1 x)', 'f(bytes32 x)', 'f(uint256[2][] x)'):
            self.assertTrue(parse_solidity_function_key(key).all_named)
        for key in ('f(uint7 x)', 'f(int264 x)', 'f(bytes0 x)', 'f(bytes33 x)', 'f(uint256[01] x)', 'f(() x)'):
            with self.subTest(key=key), self.assertRaises(SignatureError):
                parse_solidity_function_key(key)
        for key, code in [
            ('f(uint x)', 'noncanonical_solidity_type'),
            ('f(int x)', 'noncanonical_solidity_type'),
            ('f(byte x)', 'noncanonical_solidity_type'),
            ('f(uint256 x, uint256 y)', 'invalid_format_key'),
            ('f(uint256 x,uint256 x)', 'duplicate_parameter_name'),
        ]:
            with self.subTest(key=key), self.assertRaises(SignatureError) as caught:
                parse_solidity_function_key(key)
            self.assertEqual(caught.exception.code, code)

        with open('samples/valid_contract.json', encoding='utf-8') as handle:
            base = json.load(handle)

        # Duplicate canonical signature across distinct parameter names.
        doc = json.loads(json.dumps(base))
        doc['display']['formats'] = {
            'burn(uint256 amount)': {'intent': 'Burn', 'fields': [{'path': 'amount', 'label': 'Amount', 'format': 'raw'}]},
            'burn(uint256 value)': {'intent': 'Burn', 'fields': [{'path': 'value', 'label': 'Value', 'format': 'raw'}]},
        }
        self.assertIn('duplicate_function_signature', [f.code for f in validate_descriptor(doc).findings])

        # 4-byte Keccak-256 selector collision (0x42966c68).
        doc = json.loads(json.dumps(base))
        doc['display']['formats'] = {
            'burn(uint256 amount)': {'intent': 'Burn', 'fields': [{'path': 'amount', 'label': 'Amount', 'format': 'raw'}]},
            'collate_propagate_storage(bytes16 tag)': {'intent': 'Collate', 'fields': [{'path': 'tag', 'label': 'Tag', 'format': 'raw'}]},
        }
        self.assertIn('selector_collision', [f.code for f in validate_descriptor(doc).findings])

        # Zero-arg pause() emits no unnamed_function_parameters warning.
        doc = json.loads(json.dumps(base))
        doc['display']['formats'] = {
            'pause()': {'intent': 'Pause', 'fields': [{'value': 'Pause', 'label': 'Action', 'format': 'raw'}]},
        }
        self.assertEqual(validate_descriptor(doc).findings, [])

        # Unnamed non-empty withdraw(uint256) maps positionally (#.[0]) and still audits coverage.
        doc = json.loads(json.dumps(base))
        doc['display']['formats'] = {
            'withdraw(uint256)': {'intent': 'Withdraw', 'fields': [{'path': '[0]', 'label': 'Amount', 'format': 'raw'}]},
        }
        res = validate_descriptor(doc)
        self.assertEqual([(f.severity, f.code) for f in res.findings], [('warning', 'unnamed_function_parameters')])
        self.assertEqual(res.formats[0].named_parameters, ['#.[0]'])
        self.assertEqual(res.formats[0].covered_parameters, ['#.[0]'])

        # Unnamed signature cannot bypass coverage when parameters are omitted.
        doc = json.loads(json.dumps(base))
        doc['display']['formats'] = {
            'transfer(address,uint256)': {'intent': 'Transfer', 'fields': [{'value': 'Transfer', 'label': 'Action', 'format': 'raw'}]},
        }
        res = validate_descriptor(doc)
        self.assertEqual(res.formats[0].uncovered_parameters, ['#.[0]', '#.[1]'])
        self.assertIn(('error', 'uncovered_parameter'), [(f.severity, f.code) for f in res.findings])
        self.assertIn(('warning', 'unnamed_function_parameters'), [(f.severity, f.code) for f in res.findings])

        # 4-byte selector format keys are accepted, audited for fields/intent/collisions, and warn on missing signature schema.
        doc = json.loads(json.dumps(base))
        doc['display']['formats'] = {
            '0xa9059cbb': {
                'intent': 'Transfer tokens',
                'fields': [
                    {'path': '#.[0]', 'label': 'Recipient', 'format': 'addressName'},
                    {'path': '#.[1]', 'label': 'Amount', 'format': 'raw'},
                ],
            }
        }
        res = validate_descriptor(doc)
        self.assertEqual([(f.severity, f.code) for f in res.findings], [('warning', 'selector_only_format_key')])
        self.assertEqual(res.formats[0].selector, '0xa9059cbb')
        self.assertIsNone(res.formats[0].canonical_signature)

        # Selector-keyed format still rejects malformed paths/missing intent and detects collision with matching signature.
        doc['display']['formats']['0xa9059cbb']['fields'][0]['path'] = 'bad[0]'
        self.assertIn('path_missing_dot_bracket', [f.code for f in validate_descriptor(doc).findings])
        doc['display']['formats']['0xa9059cbb']['fields'][0]['path'] = '#.[0]'
        doc['display']['formats']['transfer(address to,uint256 value)'] = {
            'intent': 'Transfer',
            'fields': [
                {'path': 'to', 'label': 'To', 'format': 'addressName'},
                {'path': 'value', 'label': 'Value', 'format': 'raw'},
            ],
        }
        self.assertIn('selector_collision', [f.code for f in validate_descriptor(doc).findings])

        # CLI renders selector-keyed contract formats cleanly without crashing on canonical_signature=None.
        import contextlib, io
        from erc7730_clear_sign_check.cli import main
        sel_doc = json.loads(json.dumps(base))
        sel_doc['display']['formats'] = {
            '0xa9059cbb': {
                'intent': 'Transfer tokens',
                'fields': [{'path': '#.[0]', 'label': 'Recipient', 'format': 'addressName'}],
            }
        }
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(['-'], stdin=io.StringIO(json.dumps(sel_doc)))
        self.assertEqual(code, 0)
        self.assertIn('FORMAT: 0xa9059cbb | selector=0xa9059cbb | coverage=0/0', out.getvalue())

    def test_eip712_encode_type_sorting_cycles_and_dead_structs(self):
        from erc7730_clear_sign_check.signatures import SignatureError, parse_eip712_encode_type
        value = 'Mail(Person from,Person to,string contents)Person(string name,address wallet)'
        self.assertEqual(parse_eip712_encode_type(value).type_hash, '0xa0cedeb2dc280ba39b857546d74f5549c3a1d7bdc2dd96bf881f76108e23dac2')
        # Dynamic-array recursive struct dependencies are valid in EIP-712.
        recursive = parse_eip712_encode_type('Node(string label,Node[] children)')
        self.assertEqual(recursive.primary, 'Node')
        for value, code in [('Node(Node next)', 'eip712_struct_cycle'), ('A(B b)B(A a)', 'eip712_struct_cycle'), ('A(B b)', 'invalid_format_key'), ('A(uint256 x)B(uint256 y)', 'invalid_format_key'), ('A(B b,C c)C(uint256 x)B(uint256 y)', 'eip712_encode_type_unsorted')]:
            with self.subTest(value=value), self.assertRaises(SignatureError) as caught:
                parse_eip712_encode_type(value)
            self.assertEqual(caught.exception.code, code)

class ValidatorTests(unittest.TestCase):
    def sample(self, name='valid_contract'):
        import json
        with open('samples/' + name + '.json', encoding='utf-8') as handle:
            return json.load(handle)

    def audit(self, doc, **kwargs):
        from erc7730_clear_sign_check.validator import validate_descriptor
        return validate_descriptor(doc, **kwargs)

    def codes(self, doc, **kwargs):
        return [f.code for f in self.audit(doc, **kwargs).findings]

    def test_valid_contract_sample_passes(self):
        result = self.audit(self.sample())
        self.assertEqual(result.findings, [])
        self.assertEqual(result.formats[0].selector, '0xce999d81')
        self.assertEqual(len(result.formats[0].named_parameters), 4)
        self.assertEqual(len(result.formats[0].covered_parameters), 4)
        self.assertEqual(result.formats[0].uncovered_parameters, [])

    def test_valid_eip712_sample_passes(self):
        result = self.audit(self.sample('valid_eip712'))
        self.assertEqual(result.findings, [])
        self.assertEqual(result.formats[0].type_hash, '0xaf1b0d30d2cab0380e68f0689007e3254993c596f2fdd0aaa7f4d04f79440863')
        self.assertEqual(len(result.formats[0].named_parameters), 6)
        self.assertEqual(len(result.formats[0].covered_parameters), 6)
        self.assertEqual(result.formats[0].uncovered_parameters, [])

    def test_failing_legacy_and_paths_sample(self):
        codes = self.codes(self.sample('failing_legacy_and_paths'))
        self.assertEqual(len(codes), 7)
        self.assertEqual(set(codes), {'deprecated_schema_v1', 'deprecated_contract_abi', 'uncovered_parameter', 'path_missing_dot_bracket', 'path_stepped_slice'})

    def test_failing_intent_and_params_sample(self):
        codes = self.codes(self.sample('failing_intent_and_params'))
        self.assertEqual(len(codes), 6)
        self.assertEqual(set(codes), {'ref_dangling', 'param_mutual_exclusion', 'invalid_format_param', 'missing_fallback_intent', 'interpolated_intent_missing_field', 'interpolated_intent_non_always_field'})

    def test_schema_lifecycle_all_branches(self):
        cases = [
            (None, 'missing', 'error', 'missing_schema'),
            ('other', 'unknown', 'error', 'unknown_schema_version'),
            ('1', 'deprecated', 'error', 'deprecated_schema_v1'),
            ('1.0.0', 'deprecated', 'error', 'deprecated_schema_v1'),
            ('2.0.0', 'superseded', 'warning', 'superseded_schema_v2_0'),
            ('2', 'active', None, None),
            ('2.1.0', 'active', None, None),
            ('2.2.0', 'active', None, None),
            ('3.0.0-next', 'prerelease', 'warning', 'prerelease_schema'),
            ('3.0.0-rc.1', 'prerelease', 'warning', 'prerelease_schema'),
            ('3', 'unsupported', 'error', 'unsupported_schema_major'),
            ('3.0.0', 'unsupported', 'error', 'unsupported_schema_major'),
        ]
        for version, status, severity, expected in cases:
            with self.subTest(version=version):
                doc = self.sample()
                if version is None: del doc['$schema']
                else: doc['$schema'] = version if version == 'other' else 'erc7730-v' + version + '.schema.json'
                res = self.audit(doc)
                self.assertEqual(res.schema_status, status)
                if expected is None:
                    self.assertEqual(res.findings, [])
                else:
                    self.assertEqual([(f.severity, f.code) for f in res.findings], [(severity, expected)])

    def test_duplicate_json_key_detected_with_pointer(self):
        from erc7730_clear_sign_check.validator import parse_json
        doc, duplicates = parse_json('{"display":{"formats":{"pause()":{"intent":"a","intent":"b"}}}}')
        self.assertEqual(duplicates, ['/display/formats/pause()/intent'])
        codes = [f.code for f in self.audit(doc, duplicates=duplicates).findings]
        self.assertIn('duplicate_json_key', codes)
        self.assertIn('missing_schema', codes)

    def test_non_object_root_rejected(self):
        import contextlib, io
        from erc7730_clear_sign_check.cli import main
        for value in ([], 1, None): self.assertIn('root_not_object', self.codes(value))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(['-'], stdin=io.StringIO('[]')), 1)

    def test_context_missing_and_ambiguous_binding_type(self):
        doc = self.sample(); del doc['context']
        self.assertIn('context_missing_binding_type', self.codes(doc))
        doc = self.sample(); doc['context'] = {}
        self.assertIn('context_missing_binding_type', self.codes(doc))
        doc['context'] = {'contract': {}, 'eip712': {}}
        self.assertIn('context_ambiguous_binding_type', self.codes(doc))

    def test_deprecated_contract_abi_and_eip712_schemas(self):
        doc = self.sample(); doc['context']['contract']['abi'] = []
        self.assertIn('deprecated_contract_abi', self.codes(doc))
        doc = self.sample('valid_eip712'); doc['context']['eip712']['schemas'] = []
        self.assertIn('deprecated_eip712_schemas', self.codes(doc))

    def test_includes_valid_merge_and_warning_without_include_dir(self):
        import contextlib, io, json
        from erc7730_clear_sign_check.cli import main
        doc = self.sample('valid_with_include')
        self.assertEqual(self.codes(doc, include_dir='samples'), [])
        res = self.audit(doc)
        self.assertIn(('error', 'include_not_merged'), [(f.severity, f.code) for f in res.findings])
        # Even an otherwise complete descriptor with an unmerged include must fail CLI audit without --include-dir.
        complete_with_include = self.sample()
        complete_with_include['includes'] = './include_base_erc20.json'
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(['-'], stdin=io.StringIO(json.dumps(complete_with_include))), 1)

    def test_includes_rejects_remote_traversal_cycle_missing_and_symlink_escape(self):
        for name, code in [('https://example.com/a', 'invalid_include_path'), ('../a', 'invalid_include_path'), ('missing.json', 'include_not_found')]:
            doc = self.sample(); doc['includes'] = name
            self.assertIn(code, self.codes(doc, include_dir='samples'))
        doc = self.sample(); doc['includes'] = 'cycle_a.json'
        self.assertIn('include_cycle', self.codes(doc, include_dir='tests/fixtures'))
        self.assertIn('include_path_escape', self.codes(doc, include_dir='samples', resolve_realpath=lambda p: '/outside' if p.endswith('cycle_a.json') else '/inside'))

    def test_interpolated_intent_syntax_escaping_visibility_and_fallback(self):
        doc = self.sample(); obj = next(iter(doc['display']['formats'].values()))
        obj['interpolatedIntent'] = '{{literal}} {recipient}'
        self.assertEqual(self.codes(doc), [])
        for text in ('{', '}', '{}', '{a{b}'):
            obj['interpolatedIntent'] = text
            self.assertIn('interpolated_intent_syntax', self.codes(doc))
        obj['interpolatedIntent'] = '{missingField}'
        self.assertIn('interpolated_intent_missing_field', self.codes(doc))
        for vis in ('never', 'optional', {'ifNotIn': ['0']}, {'mustMatch': ['0']}):
            doc = self.sample(); obj = next(iter(doc['display']['formats'].values()))
            obj['interpolatedIntent'] = '{recipient}'; obj['fields'][0]['visible'] = vis
            self.assertIn('interpolated_intent_non_always_field', self.codes(doc))
        del obj['intent']
        self.assertIn('missing_fallback_intent', self.codes(doc))

    def test_cli_stdin_and_json_output_exact(self):
        import contextlib
        import io
        import json
        from erc7730_clear_sign_check.cli import main
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(['-', '--json'], stdin=io.StringIO(json.dumps(self.sample())))
        result = json.loads(output.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(result['status'], 'pass')
        self.assertEqual(result['exit_code'], 0)
        self.assertEqual(result['formats'][0]['selector'], '0xce999d81')
        self.assertEqual(result['findings'], [])

    def test_cli_strict_promotes_warning_to_exit_1(self):
        import contextlib
        import io
        import json
        from erc7730_clear_sign_check.cli import main
        doc = self.sample(); doc['$schema'] = 'erc7730-v2.0.0.schema.json'
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(['-'], stdin=io.StringIO(json.dumps(doc))), 0)
            self.assertEqual(main(['-', '--strict'], stdin=io.StringIO(json.dumps(doc))), 1)

    def test_context_contract_deployments_factory_and_unbound(self):
        doc = self.sample(); contract = doc['context']['contract']
        contract['factory'] = {'deployEvent': 'Created(address indexed instance)', 'deployments': contract.pop('deployments')}
        self.assertEqual(self.codes(doc), [])
        contract['factory']['deployEvent'] = 'bad'
        self.assertIn('invalid_deploy_event', self.codes(doc)); self.assertIn('context_unbound', self.codes(doc))
        for value in (0, -1, True, '1'):
            doc = self.sample(); doc['context']['contract']['deployments'][0]['chainId'] = value
            self.assertIn('invalid_deployment', self.codes(doc))
        doc = self.sample(); doc['context']['contract']['deployments'][0]['address'] = '0x1234'
        self.assertIn('invalid_deployment', self.codes(doc))
        doc = self.sample(); dep = doc['context']['contract']['deployments']; dep.append(dict(dep[0]))
        self.assertEqual([(f.severity, f.code) for f in self.audit(doc).findings], [('warning', 'duplicate_deployment')])

    def test_context_eip712_domain_domain_separator_and_unbound(self):
        doc = self.sample('valid_eip712'); binding = doc['context']['eip712']; binding.pop('deployments')
        binding['domain']['name'] = 'Example Protocol'
        binding['domain']['version'] = '1'
        binding['domain']['salt'] = '0x' + 'a' * 64
        self.assertEqual(self.codes(doc), [])
        for bad_domain in (
            {'name': 3.14},
            {'version': 1},
            {'name': ''},
            {'typo': 'anything'},
            {'salt': '0x1234'},
        ):
            with self.subTest(bad_domain=bad_domain):
                bad_doc = self.sample('valid_eip712')
                bad_doc['context']['eip712'].pop('deployments')
                bad_doc['context']['eip712']['domain'] = bad_domain
                codes = self.codes(bad_doc)
                self.assertIn('invalid_eip712_domain', codes)
                self.assertIn('context_unbound', codes)
        binding.pop('domain'); binding['domainSeparator'] = '0x' + '0' * 64
        self.assertEqual(self.codes(doc), [])
        binding['domainSeparator'] = '0x00'
        self.assertIn('invalid_domain_separator', self.codes(doc)); self.assertIn('context_unbound', self.codes(doc))

        # Recursive EIP-712 dynamic-array struct audits cleanly without infinite recursion.
        rec_doc = self.sample('valid_eip712')
        rec_doc['display']['formats'] = {
            'Node(string label,Node[] children)': {
                'intent': 'Sign node',
                'fields': [
                    {'path': 'label', 'label': 'Label', 'format': 'raw'},
                    {'path': 'children.[]', 'label': 'Children', 'format': 'raw'},
                ],
            }
        }
        self.assertEqual(self.codes(rec_doc), [])

    def test_ref_resolution_override_merge_dangling_and_cycle(self):
        doc = self.sample(); definition = doc['display']['definitions']['amount']
        definition['$ref'] = '$.display.definitions.amount'
        self.assertIn('ref_cycle', self.codes(doc))
        doc = self.sample()
        doc['display']['definitions']['a'] = {'$ref': '$.display.definitions.b'}
        doc['display']['definitions']['b'] = {'$ref': '$.display.definitions.a'}
        self.assertIn('ref_cycle', self.codes(doc))
        doc = self.sample(); fields = next(iter(doc['display']['formats'].values()))['fields']
        fields[1]['$ref'] = '$.display.definitions.nonexistent'
        self.assertIn('ref_dangling', self.codes(doc))
        doc = self.sample(); fields = next(iter(doc['display']['formats'].values()))['fields']
        fields[1]['params']['tokenPath'] = 'recipient'
        self.assertIn('param_mutual_exclusion', self.codes(doc))

        # Direct and mutual reference cycles through nested field groups report ref_cycle instead of RecursionError.
        import contextlib, io, json
        from erc7730_clear_sign_check.cli import main
        doc = self.sample()
        doc['display']['definitions']['loop'] = {'fields': [{'$ref': '$.display.definitions.loop'}]}
        next(iter(doc['display']['formats'].values()))['fields'] = [{'$ref': '$.display.definitions.loop'}]
        self.assertIn('ref_cycle', self.codes(doc))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(['-', '--json'], stdin=io.StringIO(json.dumps(doc)))
        self.assertEqual(code, 1)
        payload = json.loads(out.getvalue())
        self.assertIn('ref_cycle', [f['code'] for f in payload['findings']])

        doc = self.sample()
        doc['display']['definitions']['group_a'] = {'fields': [{'$ref': '$.display.definitions.group_b'}]}
        doc['display']['definitions']['group_b'] = {'fields': [{'$ref': '$.display.definitions.group_a'}]}
        next(iter(doc['display']['formats'].values()))['fields'] = [{'$ref': '$.display.definitions.group_a'}]
        self.assertIn('ref_cycle', self.codes(doc))

        # Unreferenced group-definition cycle still reports ref_cycle.
        doc = self.sample()
        doc['display']['definitions']['unused_loop'] = {'fields': [{'$ref': '$.display.definitions.unused_loop'}]}
        self.assertIn('ref_cycle', self.codes(doc))

        # Reusing the same definition across sibling fields inside a referenced group is valid (DAG, not a cycle).
        doc = self.sample()
        doc['display']['definitions']['raw_def'] = {'format': 'raw'}
        doc['display']['definitions']['pair_group'] = {
            'fields': [
                {'$ref': '$.display.definitions.raw_def', 'path': 'recipient', 'label': 'Recipient'},
                {'$ref': '$.display.definitions.raw_def', 'path': 'rateMode', 'label': 'Rate mode'},
            ]
        }
        fmt_fields = next(iter(doc['display']['formats'].values()))['fields']
        fmt_fields[0] = {'$ref': '$.display.definitions.pair_group'}
        fmt_fields.pop(2)
        self.assertEqual(self.codes(doc), [])

        # Derived group inheriting base_group and adding a local nested child reusing base_group is a finite DAG, not a cycle.
        dag_doc = self.sample('valid_eip712')
        dag_doc['display']['definitions'] = {
            'base_group': {
                'fields': [
                    {'path': 'owner', 'label': 'Owner', 'format': 'raw'},
                ]
            },
            'derived_group': {
                '$ref': '$.display.definitions.base_group',
                'fields': [
                    {'$ref': '$.display.definitions.base_group', 'path': 'inner'},
                ],
            },
        }
        dag_doc['display']['formats'] = {
            'Outer(address owner,Inner inner)Inner(address owner)': {
                'intent': 'Sign outer',
                'fields': [
                    {'$ref': '$.display.definitions.derived_group'},
                ],
            }
        }
        self.assertEqual(self.codes(dag_doc), [])

        # Format entry directly inheriting base_group and adding a local nested child reusing base_group is also valid.
        direct_dag = self.sample('valid_eip712')
        direct_dag['display']['definitions'] = {
            'base_group': {
                'fields': [
                    {'path': 'owner', 'label': 'Owner', 'format': 'raw'},
                ]
            },
        }
        direct_dag['display']['formats'] = {
            'Outer(address owner,Inner inner)Inner(address owner)': {
                'intent': 'Sign outer',
                'fields': [
                    {
                        '$ref': '$.display.definitions.base_group',
                        'fields': [
                            {'$ref': '$.display.definitions.base_group', 'path': 'inner'},
                        ],
                    }
                ],
            }
        }
        self.assertEqual(self.codes(direct_dag), [])

        # Derived group whose local child cycles back to the derived group itself still reports ref_cycle.
        derived_cycle = self.sample('valid_eip712')
        derived_cycle['display']['definitions'] = {
            'base_group': {
                'fields': [
                    {'path': 'owner', 'label': 'Owner', 'format': 'raw'},
                ]
            },
            'derived_group': {
                '$ref': '$.display.definitions.base_group',
                'fields': [
                    {'$ref': '$.display.definitions.derived_group', 'path': 'inner'},
                ],
            },
        }
        derived_cycle['display']['formats'] = {
            'Outer(address owner,Inner inner)Inner(address owner)': {
                'intent': 'Sign outer',
                'fields': [
                    {'$ref': '$.display.definitions.derived_group'},
                ],
            }
        }
        self.assertIn('ref_cycle', self.codes(derived_cycle))

        # Derived group inheriting a cyclic base still reports ref_cycle for the inherited branch.
        inherited_cycle = self.sample('valid_eip712')
        inherited_cycle['display']['definitions'] = {
            'cyclic_base': {
                'fields': [
                    {'$ref': '$.display.definitions.cyclic_base'},
                ]
            },
            'derived_group': {
                '$ref': '$.display.definitions.cyclic_base',
                'fields': [
                    {'path': 'owner', 'label': 'Owner', 'format': 'raw'},
                ],
            },
        }
        inherited_cycle['display']['formats'] = {
            'Outer(address owner)': {
                'intent': 'Sign outer',
                'fields': [
                    {'$ref': '$.display.definitions.derived_group'},
                ],
            }
        }
        self.assertIn('ref_cycle', self.codes(inherited_cycle))

    def test_metadata_constants_enums_and_maps_resolution(self):
        doc = self.sample(); fields = next(iter(doc['display']['formats'].values()))['fields']
        fields[1]['params']['token'] = '$.metadata.constants.absent'
        self.assertIn('ref_dangling', self.codes(doc))
        fields[1]['params']['token'] = {'map': '$.metadata.maps.absent', 'keyPath': 'recipient'}
        self.assertIn('ref_dangling', self.codes(doc))
        fields[1]['params']['token'] = {'map': '$.metadata.maps.tokens', 'keyPath': 'recipient'}
        self.assertEqual(self.codes(doc), [])
        fields[1]['params']['token']['keyPath'] = 'recipient[0]'
        self.assertIn('path_missing_dot_bracket', self.codes(doc))
        fields[2]['params']['$ref'] = '$.metadata.enums.absent'
        self.assertIn('ref_dangling', self.codes(doc))
        eip = self.sample('valid_eip712')
        eip['metadata']['token'] = {'name': 'Example', 'ticker': 'EXM', 'decimals': 18}
        self.assertEqual([(f.severity, f.code) for f in self.audit(eip).findings], [('warning', 'metadata_token_on_eip712')])

    def test_all_13_formats_accepted_and_unknown_format_rejected(self):
        doc = self.sample(); field = next(iter(doc['display']['formats'].values()))['fields'][0]
        for fmt, params in [('raw', {}), ('amount', {}), ('tokenAmount', {}), ('nftName', {'collection':'0x1'}), ('date', {'encoding':'timestamp'}), ('duration', {}), ('unit', {'base':'ether'}), ('enum', {'$ref':'$.metadata.enums.mode'}), ('chainId', {}), ('calldata', {'callee':'0x1'}), ('addressName', {}), ('tokenTicker', {}), ('interoperableAddressName', {})]:
            with self.subTest(fmt=fmt):
                field['format'] = fmt; field['params'] = params
                self.assertEqual(self.codes(doc), [])
        field['format'] = 'missing'; self.assertIn('unknown_format', self.codes(doc))

    def test_format_mutual_exclusions_and_required_params(self):
        cases = [
            ('tokenAmount', {'token': '0x1', 'tokenPath': 'recipient'}, 'param_mutual_exclusion'),
            ('tokenAmount', {'chainId': 1, 'chainIdPath': 'amount'}, 'param_mutual_exclusion'),
            ('nftName', {}, 'missing_required_param'),
            ('nftName', {'collection': '0x1', 'collectionPath': 'recipient'}, 'param_mutual_exclusion'),
            ('date', {}, 'missing_required_param'),
            ('date', {'encoding': 'bad'}, 'invalid_format_param'),
            ('unit', {}, 'missing_required_param'),
            ('unit', {'base': 'x', 'decimals': True}, 'invalid_format_param'),
            ('unit', {'base': 'x', 'prefix': 'yes'}, 'invalid_format_param'),
            ('enum', {}, 'missing_required_param'),
            ('calldata', {}, 'missing_required_param'),
            ('calldata', {'callee': '0x1', 'calleePath': 'recipient'}, 'param_mutual_exclusion'),
            ('calldata', {'callee': '0x1', 'selector': '0x12345678', 'selectorPath': 'shieldedNote'}, 'param_mutual_exclusion'),
            ('calldata', {'callee': '0x1', 'chainId': 1, 'chainIdPath': 'rateMode'}, 'param_mutual_exclusion'),
            ('calldata', {'callee': '0x1', 'amount': '1', 'amountPath': 'amount'}, 'param_mutual_exclusion'),
            ('calldata', {'callee': '0x1', 'spender': '0x1', 'spenderPath': 'recipient'}, 'param_mutual_exclusion'),
            ('tokenTicker', {'chainId': 1, 'chainIdPath': 'recipient'}, 'param_mutual_exclusion'),
            ('addressName', {'types': ['bad']}, 'invalid_format_param'),
            ('interoperableAddressName', {'types': ['bad']}, 'invalid_format_param'),
        ]
        for fmt, params, code in cases:
            with self.subTest(fmt=fmt, params=params):
                doc = self.sample(); field = next(iter(doc['display']['formats'].values()))['fields'][0]
                field['format'] = fmt; field['params'] = params
                self.assertIn(code, self.codes(doc))

    def test_visible_rules_and_hidden_field_exemptions(self):
        doc = self.sample(); field = next(iter(doc['display']['formats'].values()))['fields'][0]
        for visible in ('always', 'optional', 'never', {'ifNotIn':['0']}, {'mustMatch':[0]}):
            field['visible'] = visible; self.assertNotIn('invalid_visible', self.codes(doc))
        for visible in ('bad', {}, {'ifNotIn':[]}, {'ifNotIn':[0], 'mustMatch':[0]}):
            field['visible'] = visible; self.assertIn('invalid_visible', self.codes(doc))
        for hidden_vis in ('never', {'mustMatch': [0]}):
            doc = self.sample(); field = next(iter(doc['display']['formats'].values()))['fields'][0]
            field['visible'] = hidden_vis; del field['label']; del field['format']
            self.assertNotIn('missing_required_param', self.codes(doc))

    def test_encryption_separator_and_group_iteration_validation(self):
        # Valid fhevm encryption, unknown scheme warning, missing/invalid plaintextType.
        doc = self.sample(); field = next(iter(doc['display']['formats'].values()))['fields'][0]
        field['encryption'] = {'scheme': 'fhevm', 'plaintextType': 'uint64', 'fallbackLabel': 'Encrypted'}
        self.assertEqual(self.codes(doc), [])
        field['encryption'] = {'scheme': 'unknown', 'plaintextType': 'uint64'}
        self.assertEqual([(f.severity, f.code) for f in self.audit(doc).findings], [('warning', 'unknown_encryption_scheme')])
        field['encryption'] = {'scheme': 'fhevm'}
        self.assertIn('invalid_encryption', self.codes(doc))
        field['encryption'] = {'scheme': 'fhevm', 'plaintextType': 'uint'}
        self.assertIn('invalid_encryption', self.codes(doc))

        # Invalid separator placeholder and non-array target warning.
        field.pop('encryption'); field['separator'] = '{other}'
        self.assertIn('invalid_separator', self.codes(doc))
        field['separator'] = 'Item {index}: '
        self.assertEqual([(f.severity, f.code) for f in self.audit(doc).findings], [('warning', 'separator_non_array')])

        # Valid {index} separator on array targets (direct array leaf, details.[] leaf, and grouped child).
        eip = self.sample('valid_eip712')
        fmt_obj = next(iter(eip['display']['formats'].values()))
        fmt_obj['fields'][0]['fields'][1]['separator'] = 'Permit {index}: '
        self.assertEqual(self.codes(eip), [])
        eip2 = self.sample('valid_eip712')
        fmt_obj2 = next(iter(eip2['display']['formats'].values()))
        fmt_obj2['fields'][0] = {'path': 'details.[]', 'label': 'Details', 'format': 'raw', 'separator': 'Item {index}: '}
        self.assertEqual(self.codes(eip2), [])
        contract_arr = self.sample()
        contract_arr['display']['formats'] = {
            'batch(address[] recipients)': {
                'intent': 'Batch',
                'fields': [{'path': 'recipients', 'label': 'Recipients', 'format': 'raw', 'separator': '#{index}'}],
            }
        }
        self.assertEqual(self.codes(contract_arr), [])

        # Invalid group iteration.
        doc = self.sample('valid_eip712'); next(iter(doc['display']['formats'].values()))['fields'][0]['iteration'] = 'bad'
        self.assertIn('invalid_group_iteration', self.codes(doc))

    def test_field_entry_path_xor_value_and_container_path(self):
        doc = self.sample(); fields = next(iter(doc['display']['formats'].values()))['fields']
        fields.append({'value':'literal', 'label':'Literal', 'format':'raw'})
        fields.append({'path':'@.value', 'label':'Value', 'format':'raw'})
        self.assertEqual(self.codes(doc), [])
        fields[-1]['value'] = 0
        self.assertIn('invalid_field_target', self.codes(doc))
        fields[-1] = {'label': 'Neither', 'format': 'raw'}
        self.assertIn('invalid_field_target', self.codes(doc))

    def test_blind_signing_coverage_tuples_unknown_paths_and_legacy_excluded(self):
        doc = self.sample(); obj = next(iter(doc['display']['formats'].values()))
        obj['fields'][0]['path'] = 'missing'
        self.assertIn('unknown_field_path', self.codes(doc)); self.assertIn('uncovered_parameter', self.codes(doc))
        obj['fields'][0]['path'] = 'recipient.extra'
        self.assertIn('unknown_field_path', self.codes(doc)); self.assertIn('uncovered_parameter', self.codes(doc))
        obj['excluded'] = ['recipient']
        self.assertIn('deprecated_format_visibility_list', self.codes(doc)); self.assertNotIn('uncovered_parameter', self.codes(doc))

        # Nested tuple partial omission flags uncovered leaf.
        doc = self.sample(); key = next(iter(doc['display']['formats'])); doc['display']['formats'].pop(key)
        doc['display']['formats']['trade((address owner,uint256 amount) order)'] = {'intent':'Trade', 'fields':[{'path':'order.owner', 'label':'Owner', 'format':'raw'}]}
        result = self.audit(doc)
        self.assertEqual(result.formats[0].uncovered_parameters, ['#.order.amount'])
        self.assertIn('uncovered_parameter', [f.code for f in result.findings])

        # Parameter referenced only via params.tokenPath does NOT satisfy coverage.
        doc = self.sample(); key = next(iter(doc['display']['formats'])); doc['display']['formats'].pop(key)
        doc['display']['formats']['deposit(address token,uint256 amount)'] = {
            'intent': 'Deposit',
            'fields': [{'path': 'amount', 'label': 'Amount', 'format': 'tokenAmount', 'params': {'tokenPath': 'token'}}],
        }
        result = self.audit(doc)
        self.assertEqual(result.formats[0].uncovered_parameters, ['#.token'])
        self.assertIn('uncovered_parameter', [f.code for f in result.findings])

        # Multi-dimensional struct array requires every array dimension to be indexed/wildcarded.
        eip = self.sample('valid_eip712')
        old_key = next(iter(eip['display']['formats']))
        fmt_val = eip['display']['formats'].pop(old_key)
        new_key = old_key.replace('PermitDetails[] details', 'PermitDetails[][] details')
        eip['display']['formats'][new_key] = fmt_val
        self.assertIn('unknown_field_path', self.codes(eip))
        fmt_val['fields'][0]['path'] = 'details.[].[]'
        self.assertEqual(self.codes(eip), [])

        # Partial array index or bounded byte slice does not constitute complete coverage.
        doc = self.sample()
        doc['display']['formats'] = {
            'batch(address[] recipients,bytes data)': {
                'intent': 'Batch',
                'fields': [
                    {'path': 'recipients.[0]', 'label': 'First', 'format': 'raw'},
                    {'path': 'data.[0:20]', 'label': 'Prefix', 'format': 'raw'},
                ],
            }
        }
        partial = self.audit(doc)
        self.assertEqual(partial.formats[0].uncovered_parameters, ['#.recipients', '#.data'])
        self.assertEqual([f.code for f in partial.findings], ['uncovered_parameter', 'uncovered_parameter'])

        doc['display']['formats']['batch(address[] recipients,bytes data)']['fields'] = [
            {'path': 'recipients.[]', 'label': 'Recipients', 'format': 'raw'},
            {'path': 'data.[:]', 'label': 'Data', 'format': 'raw'},
        ]
        self.assertEqual(self.codes(doc), [])

        # Missing/empty/non-object display or display.formats must fail validation.
        for mutate in (
            lambda d: d.pop('display'),
            lambda d: d.__setitem__('display', []),
            lambda d: d['display'].pop('formats'),
            lambda d: d['display'].__setitem__('formats', {}),
            lambda d: d['display'].__setitem__('formats', []),
        ):
            bad = self.sample()
            mutate(bad)
            self.assertIn('missing_display_formats', self.codes(bad))

    def test_cli_missing_file_argument_exits_2(self):
        import contextlib, io
        from erc7730_clear_sign_check.cli import main
        with contextlib.redirect_stderr(io.StringIO()): self.assertEqual(main([]), 2)

    def test_cli_nonexistent_file_exits_2(self):
        import contextlib, io
        from erc7730_clear_sign_check.cli import main
        with contextlib.redirect_stderr(io.StringIO()): self.assertEqual(main(['samples/does_not_exist.json']), 2)

    def test_cli_invalid_include_dir_exits_2(self):
        import contextlib, io
        from erc7730_clear_sign_check.cli import main
        with contextlib.redirect_stderr(io.StringIO()): self.assertEqual(main(['samples/valid_contract.json', '--include-dir', 'samples/no_such_dir']), 2)

    def test_cli_malformed_json_exits_2(self):
        import contextlib, io, subprocess
        from erc7730_clear_sign_check.cli import main
        for bad in (io.StringIO('{bad json'), io.StringIO('{"a": NaN}'), io.StringIO('{"a": Infinity}'), io.StringIO('{"a": "\udcff"}'), io.BytesIO(b'{"a": "\xff"}')):
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(['-'], stdin=bad), 2)
        proc = subprocess.run(['python3', '-B', '-m', 'erc7730_clear_sign_check.cli', '-'], input=b'{"a": "\xff"}', capture_output=True)
        self.assertEqual(proc.returncode, 2)
        proc2 = subprocess.run(['python3', '-B', '-m', 'erc7730_clear_sign_check.cli', '-'], input=b'{"a": NaN}', capture_output=True)
        self.assertEqual(proc2.returncode, 2)

    def test_cli_module_entry_points_exact_sample_output(self):
        import subprocess
        expected = 'STATUS: PASS | source=samples/valid_contract.json | context=contract | schema=2 (active) | errors=0 | warnings=0\nFORMAT: repay(address recipient,uint256 amount,uint256 rateMode,bytes32 shieldedNote) | selector=0xce999d81 sig=repay(address,uint256,uint256,bytes32) | coverage=4/4\n'
        for module in ('erc7730_clear_sign_check.cli', 'erc7730_clear_sign_check'):
            result = subprocess.run(['python3', '-B', '-m', module, 'samples/valid_contract.json'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0); self.assertEqual(result.stdout, expected)
            result = subprocess.run(['python3', '-B', '-m', module, 'samples/failing_legacy_and_paths.json'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1); self.assertIn('errors=7 | warnings=0', result.stdout)
