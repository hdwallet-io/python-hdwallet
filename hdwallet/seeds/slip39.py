#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from typing import (
    List, Optional, Union
)

import re

from ..exceptions import MnemonicError
from ..mnemonics import (
    IMnemonic, SLIP39Mnemonic
)
from .iseed import ISeed


class SLIP39Seed(ISeed):
    """
    The seed recovered from SLIP39 shares. As in Trezor and other SLIP39 wallets, the master
    secret recovered from the shares (with the SLIP39 passphrase) is used directly as the
    BIP32 seed, so it is 128 to 512 bits long.

    .. note::
        This class inherits from the ``ISeed`` class, thereby ensuring that all functions are accessible.
    """

    lengths: List[int] = [32, 40, 48, 56, 64, 128]

    @classmethod
    def name(cls) -> str:
        """
        Get the name of the seeds class.

        :return: The name of the seeds class.
        :rtype: str
        """

        return "SLIP39"

    @classmethod
    def is_valid(cls, seed: str) -> bool:
        """
        Checks if the given seed is valid.

        :param seed: Hex string representing seed
        :type seed: str

        :return: True if is valid, False otherwise.
        :rtype: bool
        """

        return isinstance(seed, str) and bool(re.fullmatch(
            r'^[0-9a-fA-F]+$', seed
        )) and len(seed) in cls.lengths

    @classmethod
    def from_mnemonic(cls, mnemonic: Union[str, List[str], IMnemonic], passphrase: Optional[str] = None) -> str:
        """
        Recovers the seed from enough SLIP39 shares.

        :param mnemonic: The SLIP39 shares, one per line in a string, a list of shares, or a ``SLIP39Mnemonic``.
        :type mnemonic: Union[str, List[str], IMnemonic]
        :param passphrase: The SLIP39 passphrase used when the shares were made.
        :type passphrase: Optional[str]

        :return: The seed (the recovered master secret).
        :rtype: str

        >>> from hdwallet.seeds.slip39 import SLIP39Seed
        >>> from hdwallet.mnemonics.slip39 import SLIP39Mnemonic
        >>> shares = SLIP39Mnemonic.encode(entropy="00" * 16, groups="2/3", passphrase="TREZOR").splitlines()
        >>> SLIP39Seed.from_mnemonic(mnemonic=shares[:2], passphrase="TREZOR")
        '00000000000000000000000000000000'
        """

        if isinstance(mnemonic, IMnemonic):
            if not isinstance(mnemonic, SLIP39Mnemonic):
                raise MnemonicError(f"Invalid {cls.name()} mnemonic", expected=SLIP39Mnemonic, got=type(mnemonic))
            mnemonic = mnemonic.shares()

        return SLIP39Mnemonic.decode(mnemonic=mnemonic, passphrase=passphrase or "")
