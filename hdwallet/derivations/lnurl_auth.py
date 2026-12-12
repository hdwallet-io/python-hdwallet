#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from typing import (
    Optional, Tuple, Union
)

from ..crypto import hmac_sha256
from ..utils import (
    get_bytes, normalize_derivation
)
from ..exceptions import DerivationError
from .iderivation import IDerivation


class LNURLAuthDerivation(IDerivation):
    """
    This class implements the LNURL-auth (LUD-05) linking key derivation for BIP32 based wallets.

    A wallet has one ``hashingKey`` at ``m/138'/0``. The domain name of a service is hashed with
    HMAC-SHA256, using the private key of the ``hashingKey`` as the key, and the first 16 bytes of
    the hash are read as four big-endian unsigned 32-bit integers. Those integers are the last four
    indexes of the service specific ``linkingKey`` path ``m/138'/<long1>/<long2>/<long3>/<long4>``.

    .. note::
        This class inherits from the ``IDerivation`` class, thereby ensuring that all functions are accessible.

    An integer of ``0x80000000`` or more is a hardened index, so it is shown with ``'`` in the path.
    """

    _purpose: Tuple[int, bool] = (138, True)
    _hashing: Tuple[int, bool] = (0, False)

    def __init__(
        self,
        hashing_key: Optional[Union[str, bytes]] = None,
        domain: Optional[str] = None,
        path: Optional[str] = None
    ) -> None:
        """
        Initialize a LNURL-auth derivation object.

        Without parameters the derivation is the ``hashingKey`` path ``m/138'/0``. With a hashing key
        and a domain name it is the ``linkingKey`` path of that service. A path can be given instead
        to restore a ``linkingKey`` path which is already known.

        :param hashing_key: The private key which is derived at ``m/138'/0``, as a hex string or bytes. Default is None.
        :type hashing_key: Optional[Union[str, bytes]]
        :param domain: The full domain name of the service, as it is written in the login LNURL. Default is None.
        :type domain: Optional[str]
        :param path: The derivation path as a string, it must start with ``m/138'``. Default is None.
        :type path: Optional[str]

        :return: No return
        :rtype: NoneType
        """

        if hashing_key is not None or domain is not None:
            if path is not None:
                raise DerivationError("Path can't be used together with hashing key and domain")
            super(LNURLAuthDerivation, self).__init__()
            self.from_hashing_key(hashing_key=hashing_key, domain=domain)
        else:
            super(LNURLAuthDerivation, self).__init__(
                self.hashing_key_path() if path is None else path
            )
            if not self._derivations or self._derivations[0] != self._purpose:
                raise DerivationError(
                    "Bad LNURL-auth derivation purpose", expected="m/138'", got=self._path
                )

    @classmethod
    def name(cls) -> str:
        """
        Get the name of the derivation class.

        :return: The name of the derivation class.
        :rtype: str
        """

        return "LNURL-Auth"

    @classmethod
    def hashing_key_path(cls) -> str:
        """
        Get the derivation path of the ``hashingKey``.

        :return: The ``hashingKey`` derivation path.
        :rtype: str
        """

        return f"m/{cls._purpose[0]}'/{cls._hashing[0]}"

    def from_hashing_key(self, hashing_key: Union[str, bytes], domain: str) -> "LNURLAuthDerivation":
        """
        Sets the ``linkingKey`` derivation path of a service domain name.

        :param hashing_key: The private key which is derived at ``m/138'/0``, as a hex string or bytes.
        :type hashing_key: Union[str, bytes]
        :param domain: The full domain name of the service, as it is written in the login LNURL.
        :type domain: str

        :return: The instance of LNURLAuthDerivation after setting the ``linkingKey`` derivation path.
        :rtype: LNURLAuthDerivation
        """

        if not isinstance(hashing_key, (str, bytes)):
            raise DerivationError(
                "Bad hashing key instance", expected=(str, bytes), got=type(hashing_key)
            )
        if not isinstance(domain, str):
            raise DerivationError("Bad domain instance", expected=str, got=type(domain))
        if not domain:
            raise DerivationError("Domain name is required")

        try:
            key: bytes = get_bytes(hashing_key)
        except ValueError:
            raise DerivationError("Bad hashing key, it must be a hex string or bytes")
        if len(key) != 32:
            raise DerivationError("Bad hashing key length", expected=32, got=len(key))

        digest: bytes = hmac_sha256(key=key, data=domain.encode("utf-8"))
        self._path, self._indexes, self._derivations = normalize_derivation(indexes=[
            self._purpose[0] + 0x80000000, *[
                int.from_bytes(digest[offset:offset + 4], byteorder="big") for offset in range(0, 16, 4)
            ]
        ])
        return self

    def clean(self) -> "LNURLAuthDerivation":
        """
        Resets the derivation path to the ``hashingKey`` path ``m/138'/0``.

        :return: The instance of LNURLAuthDerivation after cleaning.
        :rtype: LNURLAuthDerivation
        """

        self._path, self._indexes, self._derivations = normalize_derivation(
            path=self.hashing_key_path()
        )
        return self

    def purpose(self) -> int:
        """
        Retrieve the purpose value.

        :return: The purpose value, which is 138.
        :rtype: int
        """

        return self._purpose[0]
