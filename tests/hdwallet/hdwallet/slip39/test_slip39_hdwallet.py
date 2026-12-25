#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.cryptocurrencies import Bitcoin, Ethereum, Cardano
from hdwallet.derivations import BIP84Derivation
from hdwallet.entropies import SLIP39Entropy
from hdwallet.hds import BIP32HD, BIP44HD, BIP84HD, CardanoHD
from hdwallet.mnemonics import BIP39Mnemonic, SLIP39Mnemonic
from hdwallet.seeds import SLIP39Seed
from hdwallet.exceptions import Error


BIP39_WORDS = (
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
)
# BIP84 m/84'/0'/0'/0/0 when the master secret 00..00 is the BIP32 seed (Trezor way)
TREZOR_ADDRESS = "bc1qsqs4ja3sm84vhtc7k3palld0nwga7tf47azjsq"
# BIP84 m/84'/0'/0'/0/0 of the BIP39 words above
BIP39_ADDRESS = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"


def bip84(**kwargs) -> HDWallet:
    return HDWallet(cryptocurrency=Bitcoin, hd=BIP84HD, **kwargs)


def address(wallet: HDWallet) -> str:
    return wallet.from_derivation(BIP84Derivation(coin_type=Bitcoin.COIN_TYPE)).address()


def test_slip39_vectors_root_xprv(data):
    # The recovered master secret is the BIP32 seed, so the root key matches every vector
    for description, shares, master_secret, xprv in data["slip39-vectors"]:
        if master_secret:
            wallet = HDWallet(cryptocurrency=Bitcoin, hd=BIP32HD, passphrase="TREZOR").from_mnemonic(
                SLIP39Mnemonic(shares)
            )
            assert wallet.entropy() == master_secret, description
            assert wallet.seed() == master_secret, description
            assert wallet.root_xprivate_key() == xprv, description


def test_slip39_trezor_way():

    shares = SLIP39Mnemonic.from_entropy(entropy="00" * 16, groups="2/3", passphrase="hdwallet").splitlines()
    for chosen in [shares[:2], shares[1:], [shares[0], shares[2]], shares]:
        wallet = bip84(passphrase="hdwallet").from_mnemonic(SLIP39Mnemonic(chosen))
        assert wallet.mnemonic() == "\n".join(chosen)
        assert wallet.entropy() == "00" * 16
        assert address(wallet) == TREZOR_ADDRESS
    # The wrong passphrase opens another wallet
    assert address(bip84().from_mnemonic(SLIP39Mnemonic(shares[:2]))) != TREZOR_ADDRESS

    assert address(bip84().from_seed(SLIP39Seed("00" * 16))) == TREZOR_ADDRESS
    assert address(bip84().from_entropy(SLIP39Entropy("00" * 16))) == TREZOR_ADDRESS
    wallet = bip84(passphrase="hdwallet").from_entropy(SLIP39Entropy("00" * 16))
    assert address(wallet) == TREZOR_ADDRESS
    assert SLIP39Mnemonic.decode(wallet.mnemonic(), passphrase="hdwallet") == "00" * 16


def test_slip39_bip39_backup_way():

    shares = SLIP39Mnemonic.from_bip39(BIP39_WORDS, groups="2/3").splitlines()
    words = SLIP39Mnemonic.to_bip39([shares[0], shares[2]])
    assert words == BIP39_WORDS
    assert address(bip84().from_mnemonic(BIP39Mnemonic(words))) == BIP39_ADDRESS
    # The same shares used the Trezor way give the Trezor wallet of that secret instead
    assert address(bip84().from_mnemonic(SLIP39Mnemonic(shares[:2]))) == TREZOR_ADDRESS
    # Recovered words also work on chains that are not BIP32, such as Cardano
    assert HDWallet(cryptocurrency=Cardano, hd=CardanoHD, cardano_type="byron-icarus").from_mnemonic(
        BIP39Mnemonic(words)
    ).root_xprivate_key()


def test_slip39_cryptocurrencies():

    shares = SLIP39Mnemonic.from_entropy(entropy="00" * 16)
    wallet = HDWallet(cryptocurrency=Ethereum, hd=BIP44HD).from_mnemonic(SLIP39Mnemonic(shares))
    assert wallet.seed() == "00" * 16
    assert "SLIP39" in Bitcoin.MNEMONICS.get_mnemonics()
    assert "SLIP39" in Ethereum.SEEDS.get_seeds()
    assert "SLIP39" not in Cardano.MNEMONICS.get_mnemonics()
    with pytest.raises(Error):
        HDWallet(cryptocurrency=Cardano, hd=CardanoHD, cardano_type="byron-icarus").from_mnemonic(
            SLIP39Mnemonic(shares)
        )
