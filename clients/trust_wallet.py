#!/usr/bin/env python3

from typing import Type

import json

from hdwallet.mnemonics import BIP39Mnemonic
from hdwallet.cryptocurrencies import (
    ICryptocurrency, TheOpenNetwork
)
from hdwallet.hds import (
    IHD, BIP32HD
)
from hdwallet.derivations import (
    IDerivation, CustomDerivation
)
from hdwallet import HDWallet


# Mnemonic of the Trust Wallet Core TON test vector, its TON address is UQDYW_1eScJVxtitoBRksvoV9cCYo4uKGWLVNIHB1JqRRyQx
# https://github.com/trustwallet/wallet-core/blob/master/tests/chains/TheOpenNetwork/TWAnyAddressTests.cpp
mnemonic: BIP39Mnemonic = BIP39Mnemonic(
    mnemonic="stuff diamond cycle federal scan spread pigeon people engage teach snack grain"
)

standards: dict = {
    "the_open_network": {
        "hd": BIP32HD,
        "derivation": CustomDerivation(path=TheOpenNetwork.DEFAULT_PATH)  # m/44'/607'/0'
    }
}

def generate_trust_wallet_hdwallet(cryptocurrency: Type[ICryptocurrency], hd: Type[IHD], network: str, derivation: IDerivation, **kwargs) -> HDWallet:
    return HDWallet(cryptocurrency=cryptocurrency, hd=hd, network=network, kwargs=kwargs).from_mnemonic(mnemonic=mnemonic).from_derivation(derivation=derivation)

print("Mnemonic:", mnemonic.mnemonic(), "\n")

# TON, Trust Wallet uses the v4r2 wallet contract and shows its non-bounceable address
ton_hdwallet: HDWallet = generate_trust_wallet_hdwallet(
    cryptocurrency=TheOpenNetwork,
    hd=standards["the_open_network"]["hd"],
    network=TheOpenNetwork.NETWORKS.MAINNET,
    derivation=standards["the_open_network"]["derivation"]
)
print(f"{ton_hdwallet.cryptocurrency()} ({ton_hdwallet.symbol()}) wallet:", json.dumps(dict(
    path=ton_hdwallet.path(),
    private_key=ton_hdwallet.private_key(),
    public_key=ton_hdwallet.public_key()[2:],
    address=ton_hdwallet.address(wallet_version="v4r2", bounceable=False),
    bounceable_address=ton_hdwallet.address(wallet_version="v4r2", bounceable=True)
), indent=4))
