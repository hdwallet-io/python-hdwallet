#!/usr/bin/env python3

"""
CashAddr address format, as specified in
https://github.com/bitcoincashorg/bitcoincash.org/blob/master/spec/cashaddr.md
"""

from typing import (
    Optional, List, Tuple
)

from .bech32 import (
    CHARSET, convertbits
)


GENERATOR: List[int] = [0x98f2bc8e61, 0x79b76d99e2, 0xf33e5fb3c4, 0xae2eabe2a8, 0x1e4f43e470]
# Hash size in bytes, indexed by the 3 size bits of the version byte
HASH_SIZES: List[int] = [20, 24, 28, 32, 40, 48, 56, 64]


def cashaddr_polymod(values: List[int]) -> int:
    """Internal function that computes the CashAddr checksum."""
    chk = 1
    for value in values:
        top = chk >> 35
        chk = ((chk & 0x07ffffffff) << 5) ^ value
        for i in range(5):
            chk ^= GENERATOR[i] if ((top >> i) & 1) else 0
    return chk ^ 1


def cashaddr_prefix_expand(prefix: str) -> List[int]:
    """Expand the prefix into values for checksum computation."""
    return [ord(x) & 0x1f for x in prefix] + [0]


def validate_version(version: int, payload_length: int) -> None:
    """Check the reserved bit and that the size bits match the hash length."""
    if version & 0x80:
        raise ValueError("Invalid CashAddr version byte, the most significant bit is reserved and must be 0")
    if HASH_SIZES[version & 0x07] != payload_length:
        raise ValueError(
            f"Invalid CashAddr hash size (expected: {HASH_SIZES[version & 0x07]}, got: {payload_length})"
        )


def cashaddr_encode(prefix: str, version: int, payload: bytes) -> str:
    """Encode a version byte and hash payload into a CashAddr address."""
    validate_version(version, len(payload))
    data = convertbits(bytes([version]) + payload, 8, 5)
    polymod = cashaddr_polymod(cashaddr_prefix_expand(prefix) + data + [0] * 8)
    checksum = [(polymod >> 5 * (7 - i)) & 0x1f for i in range(8)]
    return prefix + ":" + "".join([CHARSET[d] for d in data + checksum])


def cashaddr_decode(address: str, prefix: Optional[str] = None) -> Tuple[str, int, bytes]:
    """
    Decode a CashAddr address into its prefix, version byte and hash payload.

    The address may omit its prefix, in which case the expected prefix is required,
    since the checksum covers it. Mixed case addresses are rejected.
    """
    if address.lower() != address and address.upper() != address:
        raise ValueError("Invalid CashAddr, mixed upper and lower case")
    address = address.lower()

    if ":" in address:
        address_prefix, data_part = address.split(":", 1)
        if prefix is not None and address_prefix != prefix.lower():
            raise ValueError(f"Invalid CashAddr prefix (expected: {prefix.lower()}, got: {address_prefix})")
    elif prefix is not None:
        address_prefix, data_part = prefix.lower(), address
    else:
        raise ValueError("CashAddr without a prefix needs the expected prefix to verify its checksum")

    if not data_part or not all(x in CHARSET for x in data_part):
        raise ValueError("Invalid CashAddr characters")
    data = [CHARSET.find(x) for x in data_part]
    if len(data) <= 8 or cashaddr_polymod(cashaddr_prefix_expand(address_prefix) + data) != 0:
        raise ValueError("Invalid CashAddr checksum")

    decoded = convertbits(data[:-8], 5, 8, False)
    if decoded is None or len(decoded) < 2:
        raise ValueError("Invalid CashAddr data")
    version, payload = decoded[0], bytes(decoded[1:])
    validate_version(version, len(payload))
    return address_prefix, version, payload
