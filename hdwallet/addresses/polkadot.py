#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from typing import (
    Any, Union
)

from ..libs.base58 import (
    ensure_string, encode, decode
)
from ..eccs import (
    IPublicKey, SLIP10Ed25519PublicKey, validate_and_get_public_key
)
from ..cryptocurrencies import Polkadot
from ..crypto import blake2b_512
from ..utils import bytes_to_string
from .iaddress import IAddress


class PolkadotAddress(IAddress):  # https://developers.polkadot.com/reference/parachains/accounts/
    """
    SS58 address of an Ed25519 account. The ``public_key_address_prefix`` is the SS58 address format
    (network identifier), ``0`` for Polkadot, ``2`` for Kusama and ``42`` for generic Substrate.
    """

    public_key_address_prefix: int = Polkadot.NETWORKS.MAINNET.PUBLIC_KEY_ADDRESS_PREFIX
    checksum_prefix: bytes = Polkadot.PARAMS.CHECKSUM_PREFIX.encode()
    checksum_length: int = Polkadot.PARAMS.CHECKSUM_LENGTH

    @staticmethod
    def name() -> str:
        """
        Return the name of the cryptocurrency, which is "Polkadot".

        :return: The name of the cryptocurrency.
        :rtype: str
        """

        return "Polkadot"

    @classmethod
    def compute_checksum(cls, data: bytes) -> bytes:
        """
        Compute the SS58 checksum of the address format and public key bytes.

        :param data: The address format bytes followed by the public key.
        :type data: bytes

        :return: The checksum.
        :rtype: bytes
        """

        return blake2b_512(cls.checksum_prefix + data)[:cls.checksum_length]

    @staticmethod
    def encode_prefix(prefix: int) -> bytes:
        """
        Encode an SS58 address format, as one byte up to 63 and as two bytes from 64 to 16383.

        :param prefix: The SS58 address format.
        :type prefix: int

        :return: The encoded address format.
        :rtype: bytes
        """

        if not 0 <= prefix <= 16383 or prefix in (46, 47):  # 46 and 47 are reserved
            raise ValueError(f"Invalid SS58 address format (expected: 0-16383 except 46 and 47, got: {prefix})")
        if prefix < 64:
            return bytes([prefix])
        return bytes([
            ((prefix & 0xfc) >> 2) | 0x40, (prefix >> 8) | ((prefix & 0x03) << 6)
        ])

    @classmethod
    def encode(cls, public_key: Union[bytes, str, IPublicKey], **kwargs: Any) -> str:
        """
        Encode a public key into a Polkadot address.

        :param public_key: The public key to encode. It can be a bytes object, a string, or an IPublicKey instance.
        :type public_key: Union[bytes, str, IPublicKey]
        :param kwargs: Additional keyword arguments.
            - public_key_address_prefix: SS58 address format (optional).
        :type kwargs: Any

        :return: The encoded Polkadot address as a string.
        :rtype: str
        """

        public_key: IPublicKey = validate_and_get_public_key(
            public_key=public_key, public_key_cls=SLIP10Ed25519PublicKey
        )
        data: bytes = cls.encode_prefix(
            kwargs.get("public_key_address_prefix", cls.public_key_address_prefix)
        ) + public_key.raw_compressed()[1:]

        return ensure_string(encode(data + cls.compute_checksum(data)))

    @classmethod
    def decode(cls, address: str, **kwargs: Any) -> str:
        """
        Decode a Polkadot address back into its corresponding public key.

        :param address: The Polkadot address to decode.
        :type address: str
        :param kwargs: Additional keyword arguments.
            - public_key_address_prefix: Expected SS58 address format (optional).
        :type kwargs: Any

        :return: The decoded public key as a string.
        :rtype: str
        """

        prefix: bytes = cls.encode_prefix(
            kwargs.get("public_key_address_prefix", cls.public_key_address_prefix)
        )
        address_decode: bytes = decode(address)

        expected_length: int = (
            len(prefix) + SLIP10Ed25519PublicKey.compressed_length() - 1 + cls.checksum_length
        )
        if len(address_decode) != expected_length:
            raise ValueError(f"Invalid length (expected: {expected_length}, got: {len(address_decode)})")

        data: bytes = address_decode[:-1 * cls.checksum_length]
        checksum: bytes = address_decode[-1 * cls.checksum_length:]
        checksum_got: bytes = cls.compute_checksum(data)
        if checksum != checksum_got:
            raise ValueError(f"Invalid checksum (expected: {checksum_got.hex()}, got: {checksum.hex()})")

        prefix_got: bytes = data[:len(prefix)]
        if prefix != prefix_got:
            raise ValueError(f"Invalid prefix (expected: {prefix.hex()}, got: {prefix_got.hex()})")

        public_key: bytes = data[len(prefix):]
        if not SLIP10Ed25519PublicKey.is_valid_bytes(public_key):
            raise ValueError(f"Invalid {SLIP10Ed25519PublicKey.name()} public key {bytes_to_string(public_key)}")

        return bytes_to_string(public_key)
