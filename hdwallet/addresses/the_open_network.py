#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from typing import (
    Any, Union, Tuple, List
)
from hashlib import sha256

import base64
import binascii

from ..eccs import (
    IPublicKey, SLIP10Ed25519PublicKey, validate_and_get_public_key
)
from ..cryptocurrencies import TheOpenNetwork
from ..crypto import xmodem_crc
from ..utils import bytes_to_string
from .iaddress import IAddress


# Representation hash and depth of the official wallet contract code cells,
# https://docs.ton.org/participate/wallets/contracts
WALLET_CODES: dict = {
    "v4r2": (bytes.fromhex("feb5ff6820e2ff0d9483e7e0d62c817d846789fb4ae580c878866d959dabd5c0"), 7),
    "v5r1": (bytes.fromhex("20834b7b72b112147e1b2fb457b84e74d1a30f04f737d4f62a668e9552d2b72f"), 6)
}


def cell_hash(bits: str, refs: List[Tuple[bytes, int]] = ()) -> bytes:
    """
    Compute the representation hash of an ordinary TON cell.

    :param bits: The cell data as a string of "0" and "1".
    :type bits: str
    :param refs: The (hash, depth) of each referenced cell.
    :type refs: List[Tuple[bytes, int]]

    :return: The cell hash.
    :rtype: bytes
    """
    descriptors: bytes = bytes([len(refs), len(bits) // 8 + (len(bits) + 7) // 8])
    if len(bits) % 8:  # Pad incomplete bytes with a "1" bit followed by "0" bits
        bits += "1" + "0" * (7 - len(bits) % 8)
    data: bytes = int(bits, 2).to_bytes(len(bits) // 8, "big") if bits else b""
    return sha256(
        descriptors + data +
        b"".join(depth.to_bytes(2, "big") for _, depth in refs) +
        b"".join(_hash for _hash, _ in refs)
    ).digest()


class TheOpenNetworkAddress(IAddress):

    workchain: int = TheOpenNetwork.PARAMS.WORKCHAIN
    wallet_version: str = TheOpenNetwork.PARAMS.DEFAULT_WALLET_VERSION

    @staticmethod
    def name() -> str:
        """
        Returns the name of the cryptocurrency.

        :return: The name of the cryptocurrency.
        :rtype: str
        """

        return "The-Open-Network"

    @classmethod
    def account_id(
        cls, public_key: bytes, wallet_version: str, workchain: int, network_type: str
    ) -> bytes:
        """
        Compute the account ID of a wallet contract, the hash of its StateInit.

        :param public_key: The 32-byte Ed25519 public key.
        :type public_key: bytes
        :param wallet_version: The wallet contract version, "v4r2" or "v5r1".
        :type wallet_version: str
        :param workchain: The workchain, 0 (basechain) or -1 (masterchain).
        :type workchain: int
        :param network_type: The network, "mainnet" or "testnet".
        :type network_type: str

        :return: The 32-byte account ID.
        :rtype: bytes
        """

        if wallet_version not in WALLET_CODES:
            raise ValueError(f"Invalid wallet version (expected: {list(WALLET_CODES.keys())}, got: {wallet_version})")
        public_key_bits: str = format(int.from_bytes(public_key, "big"), "0256b")

        if wallet_version == "v4r2":
            wallet_id: int = TheOpenNetwork.PARAMS.WALLET_ID + workchain
            # seqno, wallet_id, public_key, empty plugins dictionary
            data_bits: str = format(0, "032b") + format(wallet_id, "032b") + public_key_bits + "0"
        else:
            global_id: int = (
                TheOpenNetwork.PARAMS.TESTNET_GLOBAL_ID if network_type == "testnet" else TheOpenNetwork.PARAMS.MAINNET_GLOBAL_ID
            )
            # Client context: 1 bit flag, workchain, wallet version 0 (v5r1) and subwallet number 0
            context: int = (1 << 31) | ((workchain & 0xff) << 23)
            wallet_id: int = (global_id ^ context) & 0xffffffff
            # is_signature_allowed, seqno, wallet_id, public_key, empty extensions dictionary
            data_bits: str = "1" + format(0, "032b") + format(wallet_id, "032b") + public_key_bits + "0"

        # StateInit: no split_depth, no special, code and data present, no library
        return cell_hash("00110", [WALLET_CODES[wallet_version], (cell_hash(data_bits), 0)])

    @classmethod
    def encode(cls, public_key: Union[bytes, str, IPublicKey], **kwargs: Any) -> str:
        """
        Encode a public key into a TON user-friendly wallet address.

        :param public_key: The Ed25519 public key to encode.
        :type public_key: Union[bytes, str, IPublicKey]
        :param kwargs: Additional keyword arguments.
            - wallet_version: Wallet contract version, "v4r2" (default) or "v5r1" (optional).
            - bounceable: Bounceable ("EQ...") or non-bounceable ("UQ...", default) address (optional).
            - network_type: "mainnet" (default) or "testnet" (optional).
            - workchain: 0 for basechain (default) or -1 for masterchain (optional).
        :type kwargs: Any

        :return: The encoded TON address.
        :rtype: str
        """

        public_key: IPublicKey = validate_and_get_public_key(
            public_key=public_key, public_key_cls=SLIP10Ed25519PublicKey
        )
        wallet_version: str = kwargs.get("wallet_version") or cls.wallet_version
        bounceable: bool = kwargs.get("bounceable")
        bounceable = TheOpenNetwork.PARAMS.DEFAULT_BOUNCEABLE if bounceable is None else bounceable
        network_type: str = kwargs.get("network_type") or "mainnet"
        workchain: int = kwargs.get("workchain", cls.workchain)
        if workchain not in [0, -1]:
            raise ValueError(f"Invalid workchain (expected: [0, -1], got: {workchain})")

        tag: int = TheOpenNetwork.PARAMS.BOUNCEABLE_TAG if bounceable else TheOpenNetwork.PARAMS.NON_BOUNCEABLE_TAG
        if network_type == "testnet":
            tag |= TheOpenNetwork.PARAMS.TESTNET_FLAG
        payload: bytes = bytes([tag, workchain & 0xff]) + cls.account_id(
            public_key=public_key.raw_compressed()[1:],
            wallet_version=wallet_version,
            workchain=workchain,
            network_type=network_type
        )
        return base64.urlsafe_b64encode(payload + xmodem_crc(payload)).decode()

    @classmethod
    def decode(cls, address: str, **kwargs: Any) -> str:
        """
        Decode a TON user-friendly address into its account ID.

        :param address: The TON address to decode, base64url or base64 encoded.
        :type address: str
        :param kwargs: Additional keyword arguments.
            - network_type: Expected network, "mainnet" (default) or "testnet" (optional).
        :type kwargs: Any

        :return: The account ID as a string.
        :rtype: str
        """

        network_type: str = kwargs.get("network_type") or "mainnet"
        if len(address) != 48:
            raise ValueError(f"Invalid length (expected: 48, got: {len(address)})")
        try:
            data: bytes = base64.urlsafe_b64decode(address.replace("+", "-").replace("/", "_"))
        except (binascii.Error, ValueError):
            raise ValueError("Invalid base64 address")

        payload, checksum = data[:34], data[34:]
        if xmodem_crc(payload) != checksum:
            raise ValueError("Invalid checksum")

        tag: int = payload[0]
        is_testnet: bool = bool(tag & TheOpenNetwork.PARAMS.TESTNET_FLAG)
        if tag & ~TheOpenNetwork.PARAMS.TESTNET_FLAG not in [TheOpenNetwork.PARAMS.BOUNCEABLE_TAG, TheOpenNetwork.PARAMS.NON_BOUNCEABLE_TAG]:
            raise ValueError(f"Invalid tag (got: {hex(tag)})")
        if is_testnet != (network_type == "testnet"):
            raise ValueError(f"Invalid network (expected: {network_type}, got: {'testnet' if is_testnet else 'mainnet'})")
        if payload[1] not in [0x00, 0xff]:
            raise ValueError(f"Invalid workchain (expected: [0, -1], got: {payload[1]})")

        return bytes_to_string(payload[2:])
