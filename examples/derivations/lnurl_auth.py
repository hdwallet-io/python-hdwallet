#!/usr/bin/env python3

from hdwallet import HDWallet
from hdwallet.cryptocurrencies import Bitcoin as Cryptocurrency
from hdwallet.derivations import LNURLAuthDerivation
from hdwallet.hds import BIP32HD
from hdwallet.seeds import BIP39Seed

data = {
    "name": "LNURL-Auth",
    "seed": "000102030405060708090a0b0c0d0e0f",
    "hashing_key": {
        "path": "m/138'/0",
        "private_key": "68febe924cddfedcbbbcf2e82e6c37cbd462630e13abc4a77255d23432d8cb18"
    },
    "linking_keys": [
        {
            "domain": "site.com",
            "path": "m/138'/79655297'/2016792201/271330487/1364589443'",
            "private_key": "472d46801cf24027f1bc52cdcc606b53f3b519bd9d3df28e844e978e2f4b9d23",
            "public_key": "0202c2f917944d813fe4d10c90e274eed6e505b59e5d04c93f43606c68d6095b4c"
        },
        {
            "domain": "lnurl.fiatjaf.com",
            "path": "m/138'/2065594378'/419202405/1379130842/1069395821",
            "private_key": "7d2ceb839216b41451712e852e00c34e510900ca736dedc2eefbbfc66578072a",
            "public_key": "032015210fa6fbd02a3ee7a9cadf391ad0af98246a43b7aac1f068df1c549c1210"
        }
    ]
}

hdwallet: HDWallet = HDWallet(
    cryptocurrency=Cryptocurrency, hd=BIP32HD
).from_seed(
    seed=BIP39Seed(seed=data["seed"])
)

# The wallet has one hashing key, at the m/138'/0 path
hdwallet.from_derivation(derivation=LNURLAuthDerivation())
hashing_key: str = hdwallet.private_key()

print(
    hdwallet.path() == data["hashing_key"]["path"],
    hashing_key == data["hashing_key"]["private_key"], "\n"
)

for linking_key in data["linking_keys"]:

    # Every service domain name has its own linking key
    lnurl_auth_derivation: LNURLAuthDerivation = LNURLAuthDerivation(
        hashing_key=hashing_key, domain=linking_key["domain"]
    )
    print(lnurl_auth_derivation.path() == linking_key["path"])

    hdwallet.update_derivation(derivation=lnurl_auth_derivation)

    print(
        hdwallet.path() == linking_key["path"],
        hdwallet.private_key() == linking_key["private_key"],
        hdwallet.public_key() == linking_key["public_key"], "\n"
    )

    print("Domain:", linking_key["domain"])
    print("Path:", hdwallet.path())
    print("Linking Private Key:", hdwallet.private_key())
    print("Linking Public Key:", hdwallet.public_key(), "\n")
