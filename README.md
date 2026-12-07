# erc7730-clear-sign-check

ERC-7730 descriptors need careful validation to identify blind-signing coverage gaps.

![Checks](https://github.com/bde-labs/erc7730-clear-sign-check/actions/workflows/checks.yml/badge.svg) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-blue) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/erc7730-clear-sign-check erc7730-clear-sign-check samples/valid_contract.json
pipx install git+https://github.com/bde-labs/erc7730-clear-sign-check
python3 -B -m erc7730_clear_sign_check.cli samples/valid_contract.json
```

```text
STATUS: PASS | source=samples/valid_contract.json | context=contract | schema=2 (active) | errors=0 | warnings=0
FORMAT: repay(address recipient,uint256 amount,uint256 rateMode,bytes32 shieldedNote) | selector=0xce999d81 sig=repay(address,uint256,uint256,bytes32) | coverage=4/4
```

```sh
python3 -B -m erc7730_clear_sign_check.cli samples/valid_eip712.json
```

```text
STATUS: PASS | source=samples/valid_eip712.json | context=eip712 | schema=2.1.0 (active) | errors=0 | warnings=0
FORMAT: PermitBatch(PermitDetails[] details,address spender,uint256 sigDeadline)PermitDetails(address token,uint160 amount,uint48 expiration,uint48 nonce) | typeHash=0xaf1b0d30d2cab0380e68f0689007e3254993c596f2fdd0aaa7f4d04f79440863 | coverage=6/6
```

```sh
python3 -B -m erc7730_clear_sign_check.cli samples/failing_intent_and_params.json
```

```text
STATUS: FAIL | source=samples/failing_intent_and_params.json | context=contract | schema=2 (active) | errors=6 | warnings=0
FORMAT: swap(address tokenIn,uint256 amountIn,uint256 deadline,uint256 feeBps) | selector=0xc9ec9248 sig=swap(address,uint256,uint256,uint256) | coverage=4/4
ERROR [ref_dangling] /display/formats/swap(address tokenIn,uint256 amountIn,uint256 deadline,uint256 feeBps)/fields/0/$ref: Field $ref '$.display.definitions.missingDef' does not resolve to an object in display.definitions.
ERROR [param_mutual_exclusion] /display/formats/swap(address tokenIn,uint256 amountIn,uint256 deadline,uint256 feeBps)/fields/1/params: Format 'tokenAmount' allows at most one of 'token' and 'tokenPath'.
ERROR [invalid_format_param] /display/formats/swap(address tokenIn,uint256 amountIn,uint256 deadline,uint256 feeBps)/fields/2/params/encoding: Invalid date encoding 'unix'; expected 'timestamp' or 'blockheight'.
ERROR [missing_fallback_intent] /display/formats/swap(address tokenIn,uint256 amountIn,uint256 deadline,uint256 feeBps)/intent: Required fallback 'intent' must be a non-empty string or non-empty flat string map.
ERROR [interpolated_intent_missing_field] /display/formats/swap(address tokenIn,uint256 amountIn,uint256 deadline,uint256 feeBps)/interpolatedIntent: Interpolated placeholder '{missingField}' (#.missingField) has no matching field specification in 'fields'.
ERROR [interpolated_intent_non_always_field] /display/formats/swap(address tokenIn,uint256 amountIn,uint256 deadline,uint256 feeBps)/interpolatedIntent: Interpolated placeholder '{feeBps}' references field with visibility 'never'; must be 'always'.
```

Use `--json` for machine-readable output, `--strict` to fail on warnings, and `--include-dir samples` to resolve local includes.

## What it checks

The auditor checks schema lifecycle and context bindings, strict path grammar, field `$ref`, formats and visibility, interpolated intent, Keccak-256 selectors and EIP-712 type hashes, and blind-signing parameter coverage.

## Scope and non-goals

The tool operates offline. It does not perform RPC, ENS or token-list lookups, proxy slot resolution, or signing.

## Contributing

Issues, synthetic fixtures, and pull requests are welcome. Run `bash check` before submitting changes.

Report bugs or request checks at https://github.com/bde-labs/erc7730-clear-sign-check/issues. Ask questions and share fixtures at https://github.com/bde-labs/erc7730-clear-sign-check/discussions.
