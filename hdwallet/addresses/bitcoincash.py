#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from typing import (
    Any, Union
)

from ..libs.base58 import ensure_string
from ..libs.cashaddr import (
    cashaddr_encode, cashaddr_decode
)
from ..consts import PUBLIC_KEY_TYPES
from ..eccs import (
    IPublicKey, SLIP10Secp256k1PublicKey, validate_and_get_public_key
)
from ..cryptocurrencies import BitcoinCash
from ..crypto import hash160
from ..utils import bytes_to_string
from .iaddress import IAddress


class BitcoinCashAddress(IAddress):

    hrp: str = BitcoinCash.NETWORKS.MAINNET.HRP
    public_key_address_prefix: int = BitcoinCash.NETWORKS.MAINNET.STD_PUBLIC_KEY_ADDRESS_PREFIX
    script_address_prefix: int = BitcoinCash.NETWORKS.MAINNET.STD_SCRIPT_ADDRESS_PREFIX

    @staticmethod
    def name() -> str:
        """
        Returns the name of the cryptocurrency.

        :return: The name of the address type.
        :rtype: str
        """
        return "BitcoinCash"

    @classmethod
    def encode(cls, public_key: Union[bytes, str, IPublicKey], **kwargs: Any) -> str:
        """
        Encode a public key into a Bitcoin Cash CashAddr address.

        :param public_key: The public key to encode.
        :type public_key: Union[bytes, str, IPublicKey]
        :param kwargs: Additional keyword arguments.
            - hrp: Human-readable part (optional).
            - public_key_type: Type of the public key (optional).
            - public_key_address_prefix: CashAddr version byte, 0x00 for P2PKH and 0x10 for token-aware P2PKH (optional).
        :type kwargs: Any

        :return: The encoded CashAddr address.
        :rtype: str
        """
        hrp: str = kwargs.get("hrp", cls.hrp)
        public_key_address_prefix: int = kwargs.get("public_key_address_prefix", cls.public_key_address_prefix)
        cls.validate_public_key_address_prefix(public_key_address_prefix)

        public_key: IPublicKey = validate_and_get_public_key(
            public_key=public_key, public_key_cls=SLIP10Secp256k1PublicKey
        )
        public_key_hash: bytes = hash160(
            public_key.raw_compressed()
            if kwargs.get("public_key_type", PUBLIC_KEY_TYPES.COMPRESSED) == PUBLIC_KEY_TYPES.COMPRESSED else
            public_key.raw_uncompressed()
        )
        return ensure_string(cashaddr_encode(hrp, public_key_address_prefix, public_key_hash))

    @classmethod
    def decode(cls, address: str, **kwargs: Any) -> str:
        """
        Decode a Bitcoin Cash CashAddr address.

        :param address: The CashAddr address to decode, with or without its prefix.
        :type address: str
        :param kwargs: Additional keyword arguments.
            - hrp: Human-readable part (optional).
            - public_key_address_prefix: Expected CashAddr version byte, 0x00 for P2PKH and 0x10 for token-aware P2PKH (optional).
        :type kwargs: Any

        :return: The decoded public key hash as a string.
        :rtype: str
        """
        hrp: str = kwargs.get("hrp", cls.hrp)
        public_key_address_prefix: int = kwargs.get("public_key_address_prefix", cls.public_key_address_prefix)
        cls.validate_public_key_address_prefix(public_key_address_prefix)

        _, version, address_hash = cashaddr_decode(address, hrp)
        if version != public_key_address_prefix:
            raise ValueError(
                f"Invalid CashAddr version byte (expected: {public_key_address_prefix:#04x}, got: {version:#04x})"
            )
        return bytes_to_string(address_hash)

    @staticmethod
    def validate_public_key_address_prefix(public_key_address_prefix: int) -> None:
        """
        Check that the prefix is a CashAddr P2PKH version byte for a 160-bit hash:
        0x00 for P2PKH, or 0x10 for token-aware P2PKH (CashTokens).

        :param public_key_address_prefix: The CashAddr version byte.
        :type public_key_address_prefix: int
        """
        if public_key_address_prefix not in [0x00, 0x10]:
            raise ValueError(
                f"Invalid CashAddr P2PKH version byte (expected: 0x00 or 0x10, got: {public_key_address_prefix:#04x})"
            )
