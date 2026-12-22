#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import unicodedata

from typing import (
    Optional, Union
)

from ...crypto import pbkdf2_hmac_sha512
from ...exceptions import MnemonicError
from ...utils import bytes_to_string
from ...mnemonics import (
    IMnemonic, ElectrumV2Mnemonic, ELECTRUM_V2_MNEMONIC_TYPES
)
from ..iseed import ISeed


class ElectrumV2Seed(ISeed):
    """
    This class generates a root extended private key from a given seed using the
    Electrum-V2 standard. The Electrum-V2 standard defines a method for generating mnemonic
    phrases and converting them into a binary seed used for hierarchical
    deterministic wallets.

    .. note::
        This class inherits from the ``ISeed`` class, thereby ensuring that all functions are accessible.
    """

    seed_salt_modifier: str = "electrum"
    seed_pbkdf2_rounds: int = 2048

    length = 128

    @classmethod
    def name(cls) -> str:
        """
        Get the name of the seeds class.

        :return: The name of the seeds class.
        :rtype: str
        """

        return "Electrum-V2"

    @classmethod
    def from_mnemonic(
        cls,
        mnemonic: Union[str, IMnemonic],
        passphrase: Optional[str] = None,
        mnemonic_type=ELECTRUM_V2_MNEMONIC_TYPES.STANDARD,
        legacy: bool = False
    ) -> str:
        """
        Converts an Electrum V2 mnemonic phrase to its corresponding seed.

        :param mnemonic: The mnemonic phrase to be decoded. Can be a string or an instance of `IMnemonic`.
        :type mnemonic: Union[str, IMnemonic]
        :param passphrase: An optional passphrase to strengthen the security of the seed. Defaults to None.
        :type passphrase: Optional[str]
        :param mnemonic_type: The type of Electrum V2 mnemonic, defaults to STANDARD.
        :type mnemonic_type: str
        :param legacy: Derive the seed the way hdwallet did before it followed Electrum's
            ``normalize_text``: the words in NFKD and lower case, and the passphrase in NFKD only.
            Opens Electrum-V2 mnemonics that earlier versions generated, most Spanish and Chinese ones
            not being valid Electrum seeds. Also used when ``mnemonic`` is an `ElectrumV2Mnemonic`
            created with ``legacy=True``. Defaults to `False`.
        :type legacy: bool

        :return: The derived seed as a string.
        :rtype: str
        """

        if isinstance(mnemonic, ElectrumV2Mnemonic) and mnemonic.legacy():
            legacy = True
        mnemonic = (
            mnemonic.mnemonic() if isinstance(mnemonic, IMnemonic) else mnemonic
        )
        if not ElectrumV2Mnemonic.is_valid(mnemonic=mnemonic, mnemonic_type=mnemonic_type, legacy=legacy):
            raise MnemonicError(f"Invalid {cls.name()} mnemonic words")

        if legacy:
            password: str = " ".join(ElectrumV2Mnemonic.normalize(mnemonic))
            salt: str = unicodedata.normalize("NFKD", cls.seed_salt_modifier + (passphrase or ""))
        else:
            password: str = ElectrumV2Mnemonic.normalize_text(mnemonic)
            salt: str = cls.seed_salt_modifier + ElectrumV2Mnemonic.normalize_text(passphrase or "")
        return bytes_to_string(pbkdf2_hmac_sha512(
            password=password, salt=salt, iteration_num=cls.seed_pbkdf2_rounds
        ))
