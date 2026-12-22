#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from typing import (
    Dict, List, Tuple, Union, Optional
)

import unicodedata

from ....entropies import (
    IEntropy, ElectrumV2Entropy, ELECTRUM_V2_ENTROPY_STRENGTHS
)
from ....crypto import hmac_sha512
from ....exceptions import (
    Error, EntropyError, MnemonicError
)
from ....utils import (
    get_bytes, integer_to_bytes, bytes_to_string, bytes_to_integer
)
from ....mnemonics.bip39 import BIP39Mnemonic
from ....mnemonics.electrum.v1 import ElectrumV1Mnemonic
from ...imnemonic import IMnemonic


# Code point ranges that Electrum treats as CJK, see CJK_INTERVALS in electrum/mnemonic.py
CJK_INTERVALS: List[Tuple[int, int]] = [
    (0x4E00, 0x9FFF),  # CJK Unified Ideographs
    (0x3400, 0x4DBF),  # CJK Unified Ideographs Extension A
    (0x20000, 0x2A6DF),  # CJK Unified Ideographs Extension B
    (0x2A700, 0x2B73F),  # CJK Unified Ideographs Extension C
    (0x2B740, 0x2B81F),  # CJK Unified Ideographs Extension D
    (0xF900, 0xFAFF),  # CJK Compatibility Ideographs
    (0x2F800, 0x2FA1D),  # CJK Compatibility Ideographs Supplement
    (0x3190, 0x319F),  # Kanbun
    (0x2E80, 0x2EFF),  # CJK Radicals Supplement
    (0x2F00, 0x2FDF),  # CJK Radicals
    (0x31C0, 0x31EF),  # CJK Strokes
    (0x2FF0, 0x2FFF),  # Ideographic Description Characters
    (0xE0100, 0xE01EF),  # Variation Selectors Supplement
    (0x3100, 0x312F),  # Bopomofo
    (0x31A0, 0x31BF),  # Bopomofo Extended
    (0xFF00, 0xFFEF),  # Halfwidth and Fullwidth Forms
    (0x3040, 0x309F),  # Hiragana
    (0x30A0, 0x30FF),  # Katakana
    (0x31F0, 0x31FF),  # Katakana Phonetic Extensions
    (0x1B000, 0x1B0FF),  # Kana Supplement
    (0xAC00, 0xD7AF),  # Hangul Syllables
    (0x1100, 0x11FF),  # Hangul Jamo
    (0xA960, 0xA97F),  # Hangul Jamo Extended A
    (0xD7B0, 0xD7FF),  # Hangul Jamo Extended B
    (0x3130, 0x318F),  # Hangul Compatibility Jamo
    (0xA4D0, 0xA4FF),  # Lisu
    (0x16F00, 0x16F9F),  # Miao
    (0xA000, 0xA48F),  # Yi Syllables
    (0xA490, 0xA4CF),  # Yi Radicals
]


def is_cjk(character: str) -> bool:
    code_point: int = ord(character)
    return any(start <= code_point <= end for start, end in CJK_INTERVALS)


class ELECTRUM_V2_MNEMONIC_WORDS:
    """
    Constants for electrum v2 mnemonic words.
    """

    TWELVE: int = 12
    TWENTY_FOUR: int = 24


class ELECTRUM_V2_MNEMONIC_LANGUAGES:
    """
    Constants for electrum v2 mnemonic languages.
    """

    CHINESE_SIMPLIFIED: str = "chinese-simplified"
    ENGLISH: str = "english"
    PORTUGUESE: str = "portuguese"
    SPANISH: str = "spanish"


class ELECTRUM_V2_MNEMONIC_TYPES:
    """
    Constants for electrum v2 mnemonic types.
    """

    STANDARD: str = "standard"
    SEGWIT: str = "segwit"
    STANDARD_2FA: str = "standard-2fa"
    SEGWIT_2FA: str = "segwit-2fa"


class ElectrumV2Mnemonic(IMnemonic):
    """
    An update to the ElectrumV1Mnemonic, this class supports the second version
    of Electrum's mnemonic system, offering enhanced features for secure seed
    generation.

    Here are available ``ELECTRUM_V2_MNEMONIC_LANGUAGES``:

    +-----------------------+----------------------+
    | Name                  | Value                |
    +=======================+======================+
    | TWELVE                | 12                   |
    +-----------------------+----------------------+
    | TWENTY_FOUR           | 24                   |
    +-----------------------+----------------------+

    Here are available ``ELECTRUM_V2_MNEMONIC_LANGUAGES``:

    +-----------------------+----------------------+
    | Name                  | Value                |
    +=======================+======================+
    | CHINESE_SIMPLIFIED    | chinese-simplified   |
    +-----------------------+----------------------+
    | ENGLISH               | english              |
    +-----------------------+----------------------+
    | PORTUGUESE            | portuguese           |
    +-----------------------+----------------------+
    | SPANISH               | spanish              |
    +-----------------------+----------------------+

    Here are available ``ELECTRUM_V2_MNEMONIC_TYPES``:

    +-----------------------+----------------------+
    | Name                  | Value                |
    +=======================+======================+
    | STANDARD              | standard             |
    +-----------------------+----------------------+
    | SEGWIT                | segwit               |
    +-----------------------+----------------------+
    | STANDARD_2FA          | standard-2fa         |
    +-----------------------+----------------------+
    | SEGWIT_2FA            | segwit-2fa           |
    +-----------------------+----------------------+
    """

    word_bit_length: int = 11
    words_list: List[int] = [
        ELECTRUM_V2_MNEMONIC_WORDS.TWELVE,
        ELECTRUM_V2_MNEMONIC_WORDS.TWENTY_FOUR
    ]
    words_to_entropy_strength: Dict[int, int] = {
        ELECTRUM_V2_MNEMONIC_WORDS.TWELVE: ELECTRUM_V2_ENTROPY_STRENGTHS.ONE_HUNDRED_THIRTY_TWO,
        ELECTRUM_V2_MNEMONIC_WORDS.TWENTY_FOUR: ELECTRUM_V2_ENTROPY_STRENGTHS.TWO_HUNDRED_SIXTY_FOUR
    }
    languages: List[str] = [
        ELECTRUM_V2_MNEMONIC_LANGUAGES.CHINESE_SIMPLIFIED,
        ELECTRUM_V2_MNEMONIC_LANGUAGES.ENGLISH,
        ELECTRUM_V2_MNEMONIC_LANGUAGES.PORTUGUESE,
        ELECTRUM_V2_MNEMONIC_LANGUAGES.SPANISH
    ]
    wordlist_path: Dict[str, str] = {
        ELECTRUM_V2_MNEMONIC_LANGUAGES.CHINESE_SIMPLIFIED: "electrum/v2/wordlist/chinese_simplified.txt",
        ELECTRUM_V2_MNEMONIC_LANGUAGES.ENGLISH: "electrum/v2/wordlist/english.txt",
        ELECTRUM_V2_MNEMONIC_LANGUAGES.PORTUGUESE: "electrum/v2/wordlist/portuguese.txt",
        ELECTRUM_V2_MNEMONIC_LANGUAGES.SPANISH: "electrum/v2/wordlist/spanish.txt"
    }
    mnemonic_types: Dict[str, str] = {
        ELECTRUM_V2_MNEMONIC_TYPES.STANDARD: "01",
        ELECTRUM_V2_MNEMONIC_TYPES.SEGWIT: "100",
        ELECTRUM_V2_MNEMONIC_TYPES.STANDARD_2FA: "101",
        ELECTRUM_V2_MNEMONIC_TYPES.SEGWIT_2FA: "102"
    }

    @classmethod
    def name(cls) -> str:
        """
        Get the name of the mnemonic class.

        :return: The name of the entropy class.
        :rtype: str
        """
        return "Electrum-V2"

    @classmethod
    def from_words(
        cls,
        words: int,
        language: str,
        mnemonic_type: str = ELECTRUM_V2_MNEMONIC_TYPES.STANDARD,
        max_attempts: int = 10 ** 60,
        legacy: bool = False
    ) -> str:
        """
        Generates a mnemonic phrase from a specified number of words and language.

        This method generates a mnemonic phrase with a specific number of words in the specified language.
        It ensures the generated mnemonic meets the strength requirements for the given mnemonic type.

        :param words: The number of words in the mnemonic phrase.
        :type words: int
        :param language: The language for which to generate the mnemonic phrase.
        :type language: str
        :param mnemonic_type: The type of mnemonic phrase to generate. Defaults to `STANDARD`.
        :type mnemonic_type: str, optional
        :param max_attempts: The maximum number of attempts to adjust entropy to meet strength requirements.
                             Defaults to 10^60.
        :type max_attempts: int, optional

        :param legacy: Check the version the way hdwallet did before it followed Electrum's
            ``normalize_text`` (NFKD and lower case only), to open Electrum-V2 mnemonics that earlier
            versions generated. Defaults to `False`.
        :type legacy: bool, optional
        :return: The generated mnemonic phrase.
        :rtype: str

        """

        if words not in cls.words_list:
            raise MnemonicError("Invalid mnemonic words number", expected=cls.words_list, got=words)

        return cls.from_entropy(
            entropy=ElectrumV2Entropy.generate(
                cls.words_to_entropy_strength[words]
            ),
            language=language,
            mnemonic_type=mnemonic_type,
            max_attempts=max_attempts,
            legacy=legacy
        )

    @classmethod
    def from_entropy(
        cls,
        entropy: Union[str, bytes, IEntropy],
        language: str,
        mnemonic_type: str = ELECTRUM_V2_MNEMONIC_TYPES.STANDARD,
        max_attempts: int = 10 ** 60,
        legacy: bool = False
    ) -> str:
        """
        Generates a mnemonic phrase from entropy data, ensuring it meets the required strength.

        This method generates a mnemonic phrase from the provided entropy data, validating
        its strength and ensuring it adheres to the specified mnemonic type and language.

        :param entropy: The entropy data used to generate the mnemonic phrase.
                        It can be a string, bytes, or an instance of IEntropy.
        :type entropy: Union[str, bytes, IEntropy]
        :param language: The language for which to generate the mnemonic phrase.
        :type language: str
        :param mnemonic_type: The type of mnemonic phrase to generate. Defaults to `STANDARD`.
        :type mnemonic_type: str, optional
        :param max_attempts: The maximum number of attempts to adjust entropy to meet strength requirements.
                             Defaults to `10^60`.
        :type max_attempts: int, optional

        :param legacy: Check the version the way hdwallet did before it followed Electrum's
            ``normalize_text`` (NFKD and lower case only), to open Electrum-V2 mnemonics that earlier
            versions generated. Defaults to `False`.
        :type legacy: bool, optional
        :return: The generated mnemonic phrase.
        :rtype: str
        """

        if isinstance(entropy, str) or isinstance(entropy, bytes):
            entropy: bytes = get_bytes(entropy)
        elif isinstance(entropy, ElectrumV2Entropy):
            entropy: bytes = get_bytes(entropy.entropy())
        else:
            raise EntropyError(
                "Invalid entropy instance", expected=[str, bytes, ElectrumV2Entropy], got=type(entropy)
            )

        if ElectrumV2Entropy.are_entropy_bits_enough(entropy):

            words_list: List[str] = cls.normalize(cls.get_words_list_by_language(
                language=language, wordlist_path=cls.wordlist_path
            ))
            bip39_words_list: List[str] = cls.normalize(cls.get_words_list_by_language(
                language=language, wordlist_path=BIP39Mnemonic.wordlist_path
            ))
            bip39_words_list_with_index: dict = {
                bip39_words_list[i]: i for i in range(len(bip39_words_list))
            }
            try:
                electrum_v1_words_list: List[str] = cls.normalize(cls.get_words_list_by_language(
                    language=language, wordlist_path=ElectrumV1Mnemonic.wordlist_path
                ))
                electrum_v1_words_list_with_index: dict = {
                    electrum_v1_words_list[i]: i for i in range(len(electrum_v1_words_list))
                }
            except KeyError:
                electrum_v1_words_list: List[str] = [ ]
                electrum_v1_words_list_with_index: dict = { }

            entropy: int = bytes_to_integer(entropy)
            for index in range(max_attempts):
                new_entropy: int = entropy + index
                try:
                    return cls.encode(
                        entropy=integer_to_bytes(new_entropy),
                        language=language,
                        mnemonic_type=mnemonic_type,
                        words_list=words_list,
                        bip39_words_list=bip39_words_list,
                        bip39_words_list_with_index=bip39_words_list_with_index,
                        electrum_v1_words_list=electrum_v1_words_list,
                        electrum_v1_words_list_with_index=electrum_v1_words_list_with_index,
                        legacy=legacy
                    )
                except EntropyError:
                    continue

        raise Error("Unable to generate a valid mnemonic")

    @classmethod
    def encode(
        cls,
        entropy: Union[str, bytes],
        language: str,
        mnemonic_type: str = ELECTRUM_V2_MNEMONIC_TYPES.STANDARD,
        words_list: Optional[List[str]] = None,
        bip39_words_list: Optional[List[str]] = None,
        bip39_words_list_with_index: Optional[dict] = None,
        electrum_v1_words_list: Optional[List[str]] = None,
        electrum_v1_words_list_with_index: Optional[dict] = None,
        legacy: bool = False
    ) -> str:
        """
        Generates a mnemonic phrase from entropy data.

        This method generates a mnemonic phrase from provided entropy data, ensuring
        it meets the requirements of the specified mnemonic type and language.

        :param entropy: The entropy data used to generate the mnemonic phrase.
        :type entropy: Union[str, bytes]
        :param language: The language for which to generate the mnemonic phrase.
        :type language: str
        :param mnemonic_type: The type of mnemonic phrase to generate. Defaults to `STANDARD`.
        :type mnemonic_type: str, optional
        :param words_list: Optional list of words to use for generating the mnemonic.
        :type words_list: List[str], optional
        :param bip39_words_list: Optional list of BIP39 words for validation.
        :type bip39_words_list: List[str], optional
        :param bip39_words_list_with_index: Optional dictionary mapping BIP39 words to indices.
        :type bip39_words_list_with_index: dict, optional
        :param electrum_v1_words_list: Optional list of Electrum V1 words for validation.
        :type electrum_v1_words_list: List[str], optional
        :param electrum_v1_words_list_with_index: Optional dictionary mapping Electrum V1 words to indices.
        :type electrum_v1_words_list_with_index: dict, optional

        :param legacy: Check the version the way hdwallet did before it followed Electrum's
            ``normalize_text`` (NFKD and lower case only), to open Electrum-V2 mnemonics that earlier
            versions generated. Defaults to `False`.
        :type legacy: bool, optional
        :return: The generated mnemonic phrase.
        :rtype: str
        """

        entropy: int = bytes_to_integer(get_bytes(entropy))
        if not ElectrumV2Entropy.are_entropy_bits_enough(entropy):
            raise EntropyError("Entropy bit length is not enough for generating a valid mnemonic")

        mnemonic: List[str] = []
        if not words_list:
            words_list = cls.normalize(cls.get_words_list_by_language(language=language))
        while entropy > 0:
            word_index: int = entropy % len(words_list)
            entropy //= len(words_list)
            mnemonic.append(words_list[word_index])

        # Like Electrum, never generate a mnemonic that is also a valid BIP39 mnemonic
        if BIP39Mnemonic.is_valid(
            mnemonic, words_list=bip39_words_list, words_list_with_index=bip39_words_list_with_index
        ) or not cls.is_valid(
            mnemonic=mnemonic,
            mnemonic_type=mnemonic_type,
            electrum_v1_words_list=electrum_v1_words_list,
            electrum_v1_words_list_with_index=electrum_v1_words_list_with_index,
            legacy=legacy
        ):
            raise EntropyError("Entropy bytes are not suitable for generating a valid mnemonic")

        return " ".join(cls.normalize(mnemonic))

    @classmethod
    def decode(
        cls, mnemonic: str, mnemonic_type: str = ELECTRUM_V2_MNEMONIC_TYPES.STANDARD, legacy: bool = False
    ) -> str:
        """
        Decodes a mnemonic phrase into its original entropy value.

        This method decodes the mnemonic phrase by converting it back into its original
        entropy value, validating its type, and ensuring its integrity.

        :param mnemonic: The mnemonic phrase to decode.
        :type mnemonic: str
        :param mnemonic_type: The type of mnemonic to decode. Defaults to `STANDARD`.
        :type mnemonic_type: str, optional

        :param legacy: Check the version the way hdwallet did before it followed Electrum's
            ``normalize_text`` (NFKD and lower case only), to open Electrum-V2 mnemonics that earlier
            versions generated. Defaults to `False`.
        :type legacy: bool, optional
        :return: The decoded entropy as a string.
        :rtype: str
        """

        words: list = cls.normalize(mnemonic)
        if len(words) not in cls.words_list:
            raise MnemonicError("Invalid mnemonic words count", expected=cls.words_list, got=len(words))

        if not cls.is_valid(mnemonic, mnemonic_type=mnemonic_type, legacy=legacy):
            raise MnemonicError(f"Invalid {mnemonic_type} mnemonic type words")

        words_list, language = cls.find_language(mnemonic=words)
        words_list_with_index: dict = {
            words_list[i]: i for i in range(len(words_list))
        }

        entropy: int = 0
        for word in reversed(words):
            entropy: int = (entropy * len(words_list)) + words_list_with_index[word]

        return bytes_to_string(integer_to_bytes(entropy))

    @classmethod
    def is_valid(
        cls,
        mnemonic: Union[str, List[str]],
        mnemonic_type: str = ELECTRUM_V2_MNEMONIC_TYPES.STANDARD,
        bip39_words_list: Optional[List[str]] = None,
        bip39_words_list_with_index: Optional[dict] = None,
        electrum_v1_words_list: Optional[List[str]] = None,
        electrum_v1_words_list_with_index: Optional[dict] = None,
        legacy: bool = False
    ) -> bool:
        """
        Checks if the given mnemonic is valid according to the specified mnemonic type.

        This method checks that the mnemonic is not an Electrum V1 mnemonic, and then
        that it matches the specified mnemonic type. Like in Electrum, a mnemonic that
        is also a valid BIP39 mnemonic can be valid.

        :param mnemonic: The mnemonic phrase to check.
        :type mnemonic: str or List[str]
        :param mnemonic_type: The type of mnemonic to check against. Defaults to `STANDARD`.
        :type mnemonic_type: str, optional
        :param bip39_words_list: Unused, kept for backward compatibility. A mnemonic that is
            also a valid BIP39 mnemonic is not rejected (Electrum accepts it too).
        :type bip39_words_list: List[str], optional
        :param bip39_words_list_with_index: Unused, kept for backward compatibility.
        :type bip39_words_list_with_index: dict, optional
        :param electrum_v1_words_list: Optional list of Electrum V1 words for validation.
        :type electrum_v1_words_list: List[str], optional
        :param electrum_v1_words_list_with_index: Optional dictionary mapping Electrum V1 words to indices.
        :type electrum_v1_words_list_with_index: dict, optional

        :param legacy: Check the version the way hdwallet did before it followed Electrum's
            ``normalize_text`` (NFKD and lower case only), to open Electrum-V2 mnemonics that earlier
            versions generated. Defaults to `False`.
        :type legacy: bool, optional
        :return: True if the mnemonic is valid according to the specified type, False otherwise.
        :rtype: bool
        """

        if ElectrumV1Mnemonic.is_valid(
            mnemonic, words_list=electrum_v1_words_list, words_list_with_index=electrum_v1_words_list_with_index
        ):
            return False
        return cls.is_type(
            mnemonic=mnemonic, mnemonic_type=mnemonic_type, legacy=legacy
        )

    @classmethod
    def is_type(
        cls,
        mnemonic: Union[str, List[str]],
        mnemonic_type: str = ELECTRUM_V2_MNEMONIC_TYPES.STANDARD,
        legacy: bool = False
    ) -> bool:
        """
        Checks if the given mnemonic matches the specified mnemonic type.

        :param mnemonic: The mnemonic phrase to check.
        :type mnemonic: str or List[str]
        :param mnemonic_type: The type of mnemonic to check against. Defaults to `STANDARD`.
        :type mnemonic_type: str, optional

        :param legacy: Check the version the way hdwallet did before it followed Electrum's
            ``normalize_text`` (NFKD and lower case only), to open Electrum-V2 mnemonics that earlier
            versions generated. Defaults to `False`.
        :type legacy: bool, optional
        :return: True if the mnemonic matches the specified type, False otherwise.
        :rtype: bool
        """
        mnemonic: str = mnemonic if isinstance(mnemonic, str) else " ".join(mnemonic)
        return bytes_to_string(hmac_sha512(
            b"Seed version", " ".join(cls.normalize(mnemonic)) if legacy else cls.normalize_text(mnemonic)
        )).startswith(
            cls.mnemonic_types[mnemonic_type]
        )

    def __init__(self, mnemonic: Union[str, List[str]], **kwargs) -> None:
        """
        Initialize an Electrum-V2 mnemonic.

        :param mnemonic: The mnemonic, as a string or a list of words.
        :type mnemonic: Union[str, List[str]]
        :param kwargs: ``mnemonic_type`` and ``legacy``, as for `is_valid`.

        :return: No return
        :rtype: NoneType
        """

        super(ElectrumV2Mnemonic, self).__init__(mnemonic, **kwargs)
        self._legacy: bool = bool(kwargs.get("legacy", False))

    def legacy(self) -> bool:
        """
        Whether the mnemonic is checked with the normalization of earlier hdwallet versions.

        :return: True for the legacy normalization, False for Electrum's.
        :rtype: bool
        """

        return self._legacy

    def mnemonic_type(self) -> str:
        """
        Retrieves the type of the mnemonic.

        :return: The type of the mnemonic.
        :rtype: str
        """

        return self._mnemonic_type

    @classmethod
    def normalize(cls, mnemonic: Union[str, List[str]]) -> List[str]:
        """
        Normalizes the given mnemonic by splitting it into a list of words if it is a string.

        :param mnemonic: The mnemonic value, which can be a single string of words or a list of words.
        :type mnemonic: Union[str, List[str]]

        :return: A list of words from the mnemonic.
        :rtype: List[str]
        """

        mnemonic: list = mnemonic.split() if isinstance(mnemonic, str) else mnemonic
        return list(map(lambda _: unicodedata.normalize("NFKD", _.lower()), mnemonic))

    @classmethod
    def normalize_text(cls, text: str) -> str:
        """
        Normalizes a mnemonic phrase or a passphrase the way Electrum does before hashing it
        (``normalize_text`` in electrum/mnemonic.py): NFKD, lower case, accents removed,
        whitespace collapsed to single spaces and removed between CJK characters.

        :param text: The mnemonic phrase or passphrase.
        :type text: str

        :return: The normalized text.
        :rtype: str
        """

        text: str = unicodedata.normalize("NFKD", text).lower()
        text = "".join(character for character in text if not unicodedata.combining(character))
        text = " ".join(text.split())
        return "".join(
            character for index, character in enumerate(text)
            if not (character == " " and is_cjk(text[index - 1]) and is_cjk(text[index + 1]))
        )
