#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from .ientropy import IEntropy


class SLIP39_ENTROPY_STRENGTHS:
    """
    Constants representing the entropy (master secret) strengths for SLIP39.
    """

    ONE_HUNDRED_TWENTY_EIGHT: int = 128
    ONE_HUNDRED_SIXTY: int = 160
    ONE_HUNDRED_NINETY_TWO: int = 192
    TWO_HUNDRED_TWENTY_FOUR: int = 224
    TWO_HUNDRED_FIFTY_SIX: int = 256
    FIVE_HUNDRED_TWELVE: int = 512


class SLIP39Entropy(IEntropy):
    """
    The master secret that SLIP39 splits into Shamir shares (20, 23, 27, 30, 33 or 59 words
    each). The recovered master secret is used directly as the BIP32 seed.

    The 128 to 256-bit strengths match the BIP39 entropy strengths, so a BIP39 mnemonic can be
    backed up as SLIP39 shares (see ``SLIP39Mnemonic.from_bip39``).

    .. note::
        This class inherits from the ``IEntropy`` class, thereby ensuring that all functions are accessible.

    Here are available ``SLIP39_ENTROPY_STRENGTHS``:

    +--------------------------+-------+
    | Name                     | Value |
    +==========================+=======+
    | ONE_HUNDRED_TWENTY_EIGHT |  128  |
    +--------------------------+-------+
    | ONE_HUNDRED_SIXTY        |  160  |
    +--------------------------+-------+
    | ONE_HUNDRED_NINETY_TWO   |  192  |
    +--------------------------+-------+
    | TWO_HUNDRED_TWENTY_FOUR  |  224  |
    +--------------------------+-------+
    | TWO_HUNDRED_FIFTY_SIX    |  256  |
    +--------------------------+-------+
    | FIVE_HUNDRED_TWELVE      |  512  |
    +--------------------------+-------+
    """

    strengths = [
        SLIP39_ENTROPY_STRENGTHS.ONE_HUNDRED_TWENTY_EIGHT,
        SLIP39_ENTROPY_STRENGTHS.ONE_HUNDRED_SIXTY,
        SLIP39_ENTROPY_STRENGTHS.ONE_HUNDRED_NINETY_TWO,
        SLIP39_ENTROPY_STRENGTHS.TWO_HUNDRED_TWENTY_FOUR,
        SLIP39_ENTROPY_STRENGTHS.TWO_HUNDRED_FIFTY_SIX,
        SLIP39_ENTROPY_STRENGTHS.FIVE_HUNDRED_TWELVE
    ]

    @classmethod
    def name(cls) -> str:
        """
        Get the name of the entropy class.

        :return: The name of the entropy class.
        :rtype: str
        """

        return "SLIP39"
