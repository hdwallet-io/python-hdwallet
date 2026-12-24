#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from typing import (
    Any, Union
)

import base64

from ..libs.base32 import (
    alphabet, decode
)
from ..eccs import (
    IPublicKey, SLIP10Secp256k1PublicKey, validate_and_get_public_key
)
from ..cryptocurrencies import InternetComputer
from ..crypto import (
    sha224, crc32
)
from ..utils import (
    get_bytes, bytes_to_string
)
from ..exceptions import AddressError
from .iaddress import IAddress


class InternetComputerAddress(IAddress):  # https://internetcomputer.org/docs/references/ledger
    """
    Internet Computer address of a secp256k1 public key, as an account identifier (``account-id``,
    64 hex characters, the default) or as a principal (``principal``, dash-separated base32 text).
    """

    der_public_key_prefix: bytes = bytes.fromhex(InternetComputer.PARAMS.DER_PUBLIC_KEY_PREFIX)
    self_authenticating_tag: int = InternetComputer.PARAMS.SELF_AUTHENTICATING_TAG
    account_id_domain_separator: bytes = InternetComputer.PARAMS.ACCOUNT_ID_DOMAIN_SEPARATOR.encode()

    @staticmethod
    def name() -> str:
        """
        Return the name of the cryptocurrency, which is "Internet-Computer".

        :return: The name of the cryptocurrency.
        :rtype: str
        """

        return "Internet-Computer"

    @classmethod
    def get_address_type(cls, **kwargs: Any) -> str:
        """
        Get the address type from the keyword arguments, ``account-id`` when none is given.

        :param kwargs: Keyword arguments, with the optional "address_type".
        :type kwargs: Any

        :return: The address type.
        :rtype: str
        """

        address_type: str = kwargs.get("address_type") or InternetComputer.DEFAULT_ADDRESS_TYPE
        if address_type not in InternetComputer.ADDRESS_TYPES.get_address_types():
            raise AddressError(
                f"Invalid {cls.name()} address type",
                expected=InternetComputer.ADDRESS_TYPES.get_address_types(),
                got=address_type
            )
        return address_type

    @classmethod
    def principal(cls, public_key: Union[bytes, str, IPublicKey]) -> bytes:
        """
        Get the self-authenticating principal of a public key: the SHA-224 hash of the
        DER-encoded public key, followed by the tag ``0x02``.

        :param public_key: The public key.
        :type public_key: Union[bytes, str, IPublicKey]

        :return: The 29-byte principal.
        :rtype: bytes
        """

        public_key: IPublicKey = validate_and_get_public_key(
            public_key=public_key, public_key_cls=SLIP10Secp256k1PublicKey
        )
        return sha224(
            cls.der_public_key_prefix + public_key.raw_uncompressed()
        ) + bytes([cls.self_authenticating_tag])

    @classmethod
    def account_id(cls, principal: bytes, subaccount: bytes = bytes(32)) -> bytes:
        """
        Get the account identifier of a principal and subaccount: the CRC-32 (big-endian) of
        the SHA-224 hash, followed by the hash.

        :param principal: The principal.
        :type principal: bytes
        :param subaccount: The 32-byte subaccount, zeros for the default account.
        :type subaccount: bytes

        :return: The 32-byte account identifier.
        :rtype: bytes
        """

        hash: bytes = sha224(cls.account_id_domain_separator + principal + subaccount)
        return crc32(hash) + hash

    @classmethod
    def encode(cls, public_key: Union[bytes, str, IPublicKey], **kwargs: Any) -> str:
        """
        Encode a public key into an Internet Computer address.

        :param public_key: The public key to encode. It can be a bytes object, a string, or an IPublicKey instance.
        :type public_key: Union[bytes, str, IPublicKey]
        :param kwargs: Additional keyword arguments.
            - address_type: ``account-id`` (default) or ``principal`` (optional).
        :type kwargs: Any

        :return: The encoded Internet Computer address as a string.
        :rtype: str
        """

        principal: bytes = cls.principal(public_key=public_key)
        if cls.get_address_type(**kwargs) == InternetComputer.ADDRESS_TYPES.ACCOUNT_ID:
            return cls.account_id(principal=principal).hex()

        text: str = base64.b32encode(crc32(principal) + principal).decode().lower().rstrip("=")
        return "-".join(text[index:index + 5] for index in range(0, len(text), 5))

    @classmethod
    def decode(cls, address: str, **kwargs: Any) -> str:
        """
        Decode and check an Internet Computer address. An account identifier decodes into its
        SHA-224 hash, and a principal into the SHA-224 hash of the DER-encoded public key;
        neither can be turned back into the public key.

        :param address: The Internet Computer address to decode.
        :type address: str
        :param kwargs: Additional keyword arguments.
            - address_type: ``account-id`` (default) or ``principal`` (optional).
        :type kwargs: Any

        :return: The decoded hash as a string.
        :rtype: str
        """

        if cls.get_address_type(**kwargs) == InternetComputer.ADDRESS_TYPES.ACCOUNT_ID:
            if len(address) != 64:
                raise ValueError(f"Invalid length (expected: 64, got: {len(address)})")
            try:
                address_decode: bytes = bytes.fromhex(address)
            except ValueError:
                raise ValueError(f"Invalid {cls.name()} account identifier, not a hex string")
            checksum: bytes = address_decode[:4]
            checksum_got: bytes = crc32(address_decode[4:])
            if checksum != checksum_got:
                raise ValueError(f"Invalid checksum (expected: {checksum_got.hex()}, got: {checksum.hex()})")
            return bytes_to_string(address_decode[4:])

        text: str = address.replace("-", "")
        if address != "-".join(text[index:index + 5] for index in range(0, len(text), 5)) or text != text.lower():
            raise ValueError(f"Invalid {cls.name()} principal, not lowercase groups of five characters")
        try:
            address_decode: bytes = get_bytes(decode(text, custom_alphabet=alphabet.lower()))
        except ValueError:
            raise ValueError(f"Invalid {cls.name()} principal, not lowercase base32")
        if len(address_decode) != 33:
            raise ValueError(f"Invalid length (expected: 33, got: {len(address_decode)})")
        checksum: bytes = address_decode[:4]
        principal: bytes = address_decode[4:]
        checksum_got: bytes = crc32(principal)
        if checksum != checksum_got:
            raise ValueError(f"Invalid checksum (expected: {checksum_got.hex()}, got: {checksum.hex()})")
        if principal[-1] != cls.self_authenticating_tag:
            raise ValueError(
                f"Invalid principal tag (expected: {cls.self_authenticating_tag:#04x}, got: {principal[-1]:#04x})"
            )
        return bytes_to_string(principal[:-1])
