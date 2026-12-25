#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from typing import (
    Union, Dict, List, Sequence, Tuple
)

import re

from shamir_mnemonic import (
    generate_mnemonics, combine_mnemonics, MnemonicError as ShamirMnemonicError
)
from shamir_mnemonic.share import Share

from ...entropies import (
    IEntropy, SLIP39Entropy, SLIP39_ENTROPY_STRENGTHS
)
from ...exceptions import (
    Error, EntropyError, MnemonicError
)
from ...utils import (
    get_bytes, bytes_to_string
)
from ..imnemonic import IMnemonic
from ..bip39 import BIP39Mnemonic


class SLIP39_MNEMONIC_WORDS:

    TWENTY: int = 20
    TWENTY_THREE: int = 23
    TWENTY_SEVEN: int = 27
    THIRTY: int = 30
    THIRTY_THREE: int = 33
    FIFTY_NINE: int = 59


class SLIP39_MNEMONIC_LANGUAGES:

    ENGLISH: str = "english"


GroupsType = Sequence[Union[Tuple[int, int], List[int], str]]


class SLIP39Mnemonic(IMnemonic):
    """
    Implements SLIP39 (Shamir's Secret-Sharing for Mnemonic Codes): a master secret is split
    into shares, optionally in groups, and any threshold of them recovers it. The share maths
    comes from Trezor's reference implementation, ``shamir-mnemonic``.

    A SLIP39 mnemonic holds one or more shares, one share per line. Enough shares must be
    given to recover the master secret, which is then used directly as the BIP32 seed, as
    Trezor and other SLIP39 wallets do.

    To back up an existing BIP39 mnemonic as SLIP39 shares instead, use ``from_bip39`` and
    recover the same BIP39 words with ``to_bip39``.

    Here are available ``SLIP39_MNEMONIC_WORDS`` (words per share):

    +-----------------------+----------------------+
    | Name                  | Value                |
    +=======================+======================+
    | TWENTY                | 20                   |
    +-----------------------+----------------------+
    | TWENTY_THREE          | 23                   |
    +-----------------------+----------------------+
    | TWENTY_SEVEN          | 27                   |
    +-----------------------+----------------------+
    | THIRTY                | 30                   |
    +-----------------------+----------------------+
    | THIRTY_THREE          | 33                   |
    +-----------------------+----------------------+
    | FIFTY_NINE            | 59                   |
    +-----------------------+----------------------+

    Here are available ``SLIP39_MNEMONIC_LANGUAGES``:

    +-----------------------+----------------------+
    | Name                  | Value                |
    +=======================+======================+
    | ENGLISH               | english              |
    +-----------------------+----------------------+
    """

    words_list: List[int] = [
        SLIP39_MNEMONIC_WORDS.TWENTY,
        SLIP39_MNEMONIC_WORDS.TWENTY_THREE,
        SLIP39_MNEMONIC_WORDS.TWENTY_SEVEN,
        SLIP39_MNEMONIC_WORDS.THIRTY,
        SLIP39_MNEMONIC_WORDS.THIRTY_THREE,
        SLIP39_MNEMONIC_WORDS.FIFTY_NINE
    ]
    words_to_entropy_strength: Dict[int, int] = {
        SLIP39_MNEMONIC_WORDS.TWENTY: SLIP39_ENTROPY_STRENGTHS.ONE_HUNDRED_TWENTY_EIGHT,
        SLIP39_MNEMONIC_WORDS.TWENTY_THREE: SLIP39_ENTROPY_STRENGTHS.ONE_HUNDRED_SIXTY,
        SLIP39_MNEMONIC_WORDS.TWENTY_SEVEN: SLIP39_ENTROPY_STRENGTHS.ONE_HUNDRED_NINETY_TWO,
        SLIP39_MNEMONIC_WORDS.THIRTY: SLIP39_ENTROPY_STRENGTHS.TWO_HUNDRED_TWENTY_FOUR,
        SLIP39_MNEMONIC_WORDS.THIRTY_THREE: SLIP39_ENTROPY_STRENGTHS.TWO_HUNDRED_FIFTY_SIX,
        SLIP39_MNEMONIC_WORDS.FIFTY_NINE: SLIP39_ENTROPY_STRENGTHS.FIVE_HUNDRED_TWELVE
    }
    languages: List[str] = [
        SLIP39_MNEMONIC_LANGUAGES.ENGLISH
    ]
    wordlist_path: Dict[str, str] = {
        SLIP39_MNEMONIC_LANGUAGES.ENGLISH: "slip39/wordlist/english.txt"
    }

    _shares: List[str]

    def __init__(self, mnemonic: Union[str, List[str]], **kwargs) -> None:
        """
        Initialize a SLIP39 mnemonic from its shares.

        :param mnemonic: The shares, one per line in a string, or a list of shares.
        :type mnemonic: Union[str, List[str]]
        :param passphrase: Optional SLIP39 passphrase, used only to check the shares can be recovered.
        :type passphrase: str

        :return: No return
        :rtype: NoneType
        """

        self._shares = self.normalize(mnemonic)
        if not self.is_valid(self._shares, **kwargs):
            raise MnemonicError("Invalid SLIP39 mnemonic shares")
        self._mnemonic = self._shares
        self._language = SLIP39_MNEMONIC_LANGUAGES.ENGLISH
        self._mnemonic_type = None
        self._words = len(self._shares[0].split())

    @classmethod
    def name(cls) -> str:
        """
        Get the name of the mnemonic class.

        :return: The name of the mnemonic class.
        :rtype: str
        """

        return "SLIP39"

    def mnemonic(self) -> str:
        """
        Get the shares, one share per line.

        :return: The shares.
        :rtype: str
        """

        return "\n".join(self._shares)

    def shares(self) -> List[str]:
        """
        Get the shares as a list.

        :return: The shares.
        :rtype: List[str]
        """

        return list(self._shares)

    @classmethod
    def from_words(cls, words: int, language: str = SLIP39_MNEMONIC_LANGUAGES.ENGLISH, **kwargs) -> str:
        """
        Generates a random master secret and splits it into SLIP39 shares with the given
        number of words each (a single 1-of-1 share by default).

        :param words: The number of words in each share.
        :type words: int
        :param language: The language, only ``english``.
        :type language: str
        :param kwargs: ``group_threshold``, ``groups``, ``passphrase``, ``extendable`` and
            ``iteration_exponent``, see ``encode``.

        :return: The shares, one per line.
        :rtype: str

        >>> from hdwallet.mnemonics.slip39.mnemonic import SLIP39Mnemonic
        >>> len(SLIP39Mnemonic.from_words(words=20, language="english").split())
        20
        """

        if words not in cls.words_list:
            raise MnemonicError("Invalid mnemonic words number", expected=cls.words_list, got=words)

        return cls.from_entropy(
            entropy=SLIP39Entropy.generate(cls.words_to_entropy_strength[words]), language=language, **kwargs
        )

    @classmethod
    def from_entropy(
        cls, entropy: Union[str, bytes, IEntropy], language: str = SLIP39_MNEMONIC_LANGUAGES.ENGLISH, **kwargs
    ) -> str:
        """
        Splits the entropy (master secret) into SLIP39 shares.

        :param entropy: The master secret, 128 to 512 bits.
        :type entropy: Union[str, bytes, IEntropy]
        :param language: The language, only ``english``.
        :type language: str
        :param kwargs: ``group_threshold``, ``groups``, ``passphrase``, ``extendable`` and
            ``iteration_exponent``, see ``encode``.

        :return: The shares, one per line.
        :rtype: str
        """

        if isinstance(entropy, (str, bytes)):
            return cls.encode(entropy=entropy, language=language, **kwargs)
        elif isinstance(entropy, SLIP39Entropy):
            return cls.encode(entropy=entropy.entropy(), language=language, **kwargs)
        raise EntropyError(
            "Invalid entropy instance", expected=[str, bytes, SLIP39Entropy], got=type(entropy)
        )

    @classmethod
    def parse_groups(cls, groups: Union[str, GroupsType]) -> List[Tuple[int, int]]:
        """
        Parses SLIP39 groups into ``(threshold, count)`` pairs.

        Each group is a ``(threshold, count)`` pair or a ``"threshold/count"`` string, and a
        string of groups is separated by commas, like ``"2/3,3/5"``.

        :param groups: The groups.
        :type groups: Union[str, Sequence[Union[Tuple[int, int], List[int], str]]]

        :return: The ``(threshold, count)`` pairs.
        :rtype: List[Tuple[int, int]]

        >>> from hdwallet.mnemonics.slip39.mnemonic import SLIP39Mnemonic
        >>> SLIP39Mnemonic.parse_groups("2/3,3/5")
        [(2, 3), (3, 5)]
        """

        if isinstance(groups, str):
            groups = [group for group in groups.split(",") if group.strip()]

        parsed: List[Tuple[int, int]] = []
        for group in groups:
            if isinstance(group, str):
                match = re.fullmatch(r"\s*(\d+)\s*/\s*(\d+)\s*", group)
                if not match:
                    raise MnemonicError("Invalid SLIP39 group, expected threshold/count like 2/3", got=group)
                threshold, count = int(match.group(1)), int(match.group(2))
            else:
                threshold, count = int(group[0]), int(group[1])
            if not 1 <= threshold <= count:
                raise MnemonicError(
                    "Invalid SLIP39 group threshold", expected=f"1 <= threshold <= {count}", got=threshold
                )
            parsed.append((threshold, count))

        if not parsed:
            raise MnemonicError("SLIP39 needs at least one group")
        return parsed

    @classmethod
    def encode(
        cls,
        entropy: Union[str, bytes],
        language: str = SLIP39_MNEMONIC_LANGUAGES.ENGLISH,
        group_threshold: int = 1,
        groups: Union[str, GroupsType] = ((1, 1),),
        passphrase: str = "",
        extendable: bool = True,
        iteration_exponent: int = 1
    ) -> str:
        """
        Splits the entropy (master secret) into SLIP39 shares.

        :param entropy: The master secret, 128 to 512 bits.
        :type entropy: Union[str, bytes]
        :param language: The language, only ``english``.
        :type language: str
        :param group_threshold: How many groups are needed to recover the secret.
        :type group_threshold: int
        :param groups: The ``(threshold, count)`` of each group, e.g. ``[(2, 3), (3, 5)]`` or ``"2/3,3/5"``.
        :type groups: Union[str, Sequence[Union[Tuple[int, int], List[int], str]]]
        :param passphrase: The SLIP39 passphrase that encrypts the master secret.
        :type passphrase: str
        :param extendable: Whether more shares can be added later for the same secret.
        :type extendable: bool
        :param iteration_exponent: The PBKDF2 iteration exponent of the encryption.
        :type iteration_exponent: int

        :return: The shares, one per line, group by group.
        :rtype: str

        >>> from hdwallet.mnemonics.slip39.mnemonic import SLIP39Mnemonic
        >>> shares = SLIP39Mnemonic.encode(entropy="00" * 16, group_threshold=1, groups=[(2, 3)])
        >>> len(shares.splitlines())
        3
        """

        if not cls.is_valid_language(language=language):
            raise MnemonicError("Invalid language", expected=cls.languages, got=language)

        try:
            master_secret: bytes = get_bytes(entropy)
        except ValueError as error:
            raise EntropyError("Invalid entropy data") from error
        if not SLIP39Entropy.is_valid_bytes_strength(len(master_secret)):
            raise EntropyError(
                "Unsupported entropy strength", expected=SLIP39Entropy.strengths, got=len(master_secret) * 8
            )

        parsed_groups: List[Tuple[int, int]] = cls.parse_groups(groups)
        if not 1 <= group_threshold <= len(parsed_groups):
            raise MnemonicError(
                "Invalid SLIP39 group threshold", expected=f"1 <= group threshold <= {len(parsed_groups)}",
                got=group_threshold
            )

        try:
            group_shares: List[List[str]] = generate_mnemonics(
                group_threshold=group_threshold,
                groups=parsed_groups,
                master_secret=master_secret,
                passphrase=passphrase.encode("utf-8"),
                extendable=extendable,
                iteration_exponent=iteration_exponent
            )
        except (ValueError, ShamirMnemonicError) as error:
            raise MnemonicError(f"Unable to create SLIP39 shares: {error}") from error

        return "\n".join(share for shares in group_shares for share in shares)

    @classmethod
    def decode(cls, mnemonic: Union[str, List[str]], passphrase: str = "", **kwargs) -> str:
        """
        Recovers the entropy (master secret) from enough SLIP39 shares.

        The passphrase is not checked: every passphrase recovers a valid, different master
        secret, so the wrong passphrase opens a different wallet.

        :param mnemonic: The shares, one per line in a string, or a list of shares.
        :type mnemonic: Union[str, List[str]]
        :param passphrase: The SLIP39 passphrase used when the shares were made.
        :type passphrase: str

        :return: The master secret.
        :rtype: str
        """

        shares: List[str] = cls.select(cls.normalize(mnemonic))
        try:
            return bytes_to_string(combine_mnemonics(
                mnemonics=shares, passphrase=(passphrase or "").encode("utf-8")
            ))
        except (ValueError, KeyError, ShamirMnemonicError) as error:
            raise MnemonicError(f"Unable to recover SLIP39 shares: {error}") from error

    @classmethod
    def select(cls, shares: List[str]) -> List[str]:
        """
        Picks exactly enough shares to recover the master secret: the first ``member_threshold``
        shares of the first ``group_threshold`` complete groups. Users can then pass every share
        they have, also more than the thresholds need. When the shares are not enough (or not
        readable), they are returned unchanged, so the recovery reports the real problem.

        :param shares: The normalized shares.
        :type shares: List[str]

        :return: The shares to recover with.
        :rtype: List[str]
        """

        try:
            parsed = [(share, Share.from_mnemonic(share)) for share in shares]
        except (ValueError, KeyError, ShamirMnemonicError):
            return shares
        if not parsed or len({
            (info.identifier, info.extendable, info.iteration_exponent, info.group_threshold, info.group_count)
            for _, info in parsed
        }) != 1:
            return shares

        groups: Dict[int, List[Tuple[str, Share]]] = {}
        for share, info in parsed:
            members = groups.setdefault(info.group_index, [])
            same = [known for known, member in members if member.index == info.index]
            if same and same[0] != share:  # Same member index, different share
                return shares
            if members and members[0][1].member_threshold != info.member_threshold:
                return shares
            if not same:
                members.append((share, info))

        group_threshold: int = parsed[0][1].group_threshold
        complete: List[List[Tuple[str, Share]]] = [
            members for members in groups.values()
            if len(members) >= members[0][1].member_threshold
        ]
        if len(complete) < group_threshold:
            return shares
        return [
            share for members in complete[:group_threshold]
            for share, _ in members[:members[0][1].member_threshold]
        ]

    @classmethod
    def from_bip39(
        cls,
        mnemonic: Union[str, BIP39Mnemonic],
        group_threshold: int = 1,
        groups: Union[str, GroupsType] = ((1, 1),),
        passphrase: str = "",
        extendable: bool = True,
        iteration_exponent: int = 1
    ) -> str:
        """
        Backs up a BIP39 mnemonic as SLIP39 shares.

        The shares hold the BIP39 entropy, so ``to_bip39`` recovers the same BIP39 words, which
        then open the same wallet on every chain that accepts BIP39. These shares are a backup
        of the BIP39 words: used directly as SLIP39 shares, they open a different wallet.

        :param mnemonic: The BIP39 mnemonic (12 to 24 words).
        :type mnemonic: Union[str, BIP39Mnemonic]
        :param group_threshold: How many groups are needed to recover the words.
        :type group_threshold: int
        :param groups: The ``(threshold, count)`` of each group, e.g. ``[(2, 3)]`` or ``"2/3"``.
        :type groups: Union[str, Sequence[Union[Tuple[int, int], List[int], str]]]
        :param passphrase: The SLIP39 passphrase that encrypts the backup (not the BIP39 passphrase).
        :type passphrase: str
        :param extendable: Whether more shares can be added later for the same words.
        :type extendable: bool
        :param iteration_exponent: The PBKDF2 iteration exponent of the encryption.
        :type iteration_exponent: int

        :return: The shares, one per line, group by group.
        :rtype: str

        >>> from hdwallet.mnemonics.slip39.mnemonic import SLIP39Mnemonic
        >>> words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        >>> SLIP39Mnemonic.to_bip39(SLIP39Mnemonic.from_bip39(words, groups="2/3").splitlines()[:2]) == words
        True
        """

        if isinstance(mnemonic, BIP39Mnemonic):
            mnemonic = mnemonic.mnemonic()
        if not BIP39Mnemonic.is_valid(mnemonic):
            raise MnemonicError("Invalid BIP39 mnemonic words")

        return cls.encode(
            entropy=BIP39Mnemonic.decode(mnemonic),
            group_threshold=group_threshold,
            groups=groups,
            passphrase=passphrase,
            extendable=extendable,
            iteration_exponent=iteration_exponent
        )

    @classmethod
    def to_bip39(
        cls, mnemonic: Union[str, List[str], "SLIP39Mnemonic"], passphrase: str = "", language: str = "english"
    ) -> str:
        """
        Recovers the BIP39 mnemonic backed up with ``from_bip39``.

        :param mnemonic: Enough SLIP39 shares, one per line in a string, or a list of shares.
        :type mnemonic: Union[str, List[str], SLIP39Mnemonic]
        :param passphrase: The SLIP39 passphrase used for the backup.
        :type passphrase: str
        :param language: The language of the BIP39 words.
        :type language: str

        :return: The BIP39 mnemonic.
        :rtype: str
        """

        if isinstance(mnemonic, SLIP39Mnemonic):
            mnemonic = mnemonic.shares()
        entropy: str = cls.decode(mnemonic, passphrase=passphrase)
        try:
            return BIP39Mnemonic.from_entropy(entropy=entropy, language=language)
        except Error as error:
            raise MnemonicError(
                "These SLIP39 shares do not hold a BIP39 backup", detail=str(error)
            ) from error

    @classmethod
    def is_valid_share(cls, share: str) -> bool:
        """
        Checks if a single share is well formed, with a valid checksum.

        :param share: The share.
        :type share: str

        :return: True if the share is valid, False otherwise.
        :rtype: bool
        """

        try:
            Share.from_mnemonic(" ".join(share.lower().split()))
            return True
        except (ValueError, KeyError, ShamirMnemonicError):
            return False

    @classmethod
    def normalize(cls, mnemonic: Union[str, List[str]]) -> List[str]:
        """
        Normalizes the shares: a string with one share per line (or shares separated by
        commas or semicolons), or a list of shares, each in lower case with single spaces.

        :param mnemonic: The shares.
        :type mnemonic: Union[str, List[str]]

        :return: The shares.
        :rtype: List[str]
        """

        if isinstance(mnemonic, str):
            mnemonic = re.split(r"[\n\r,;]+", mnemonic)
        return [" ".join(share.lower().split()) for share in mnemonic if share.strip()]
