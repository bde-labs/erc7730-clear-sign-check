from __future__ import annotations

# Keccak-f[1600] round constants and rotation offsets.
_ROUND = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
    0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_ROT = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2),
        (62, 6, 43, 15, 61), (28, 55, 25, 21, 56),
        (27, 20, 39, 8, 14))
_MASK = (1 << 64) - 1


def _rot(value: int, count: int) -> int:
    return ((value << count) | (value >> (64 - count))) & _MASK


def _permute(state: list) -> None:
    for constant in _ROUND:
        columns = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        delta = [columns[(x - 1) % 5] ^ _rot(columns[(x + 1) % 5], 1) for x in range(5)]
        for y in range(5):
            for x in range(5):
                state[x + 5 * y] ^= delta[x]
        shifted = [0] * 25
        for y in range(5):
            for x in range(5):
                shifted[y + 5 * ((2 * x + 3 * y) % 5)] = _rot(state[x + 5 * y], _ROT[x][y])
        for y in range(5):
            for x in range(5):
                state[x + 5 * y] = shifted[x + 5 * y] ^ ((~shifted[(x + 1) % 5 + 5 * y]) & shifted[(x + 2) % 5 + 5 * y])
        state[0] ^= constant


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    padded.extend(b'\x00' * ((rate - len(padded) % rate) % rate))
    padded[-1] |= 0x80
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for lane in range(rate // 8):
            state[lane] ^= int.from_bytes(block[lane * 8:lane * 8 + 8], 'little')
        _permute(state)
    return b''.join(lane.to_bytes(8, 'little') for lane in state)[:32]


def function_selector(canonical_signature: str) -> str:
    return '0x' + keccak256(canonical_signature.encode('utf-8'))[:4].hex()


def type_hash(encode_type: str) -> str:
    return '0x' + keccak256(encode_type.encode('utf-8')).hex()
