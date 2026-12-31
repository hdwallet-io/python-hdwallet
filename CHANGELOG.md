# Changelog

## [v3.9.3](https://github.com/hdwallet-io/python-hdwallet/tree/v3.9.3) (2027-01-01)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.9.2...v3.9.3)

**Enhancements:**

- Update: `BIP38` in the README and docs features table and the cryptocurrencies table links to [python-bip38](https://github.com/hdwallet-io/python-bip38), and the Others features are in alphabetical order. [@meherett](https://github.com/meherett)

**Fix Bugs:**

- Fix: Ethereum and XinFin address decode reject non-hexadecimal characters, so values like `0x` + 40 `g` or `!` with a matching EIP-55 checksum case are no longer accepted as addresses (GHSA-34mm-p2q9-7cqf). [@Tenguu0](https://github.com/Tenguu0) [@meherett](https://github.com/meherett)
- Fix: Shentu addresses use the `shentu` prefix the chain has required since 2023 (was `certik`); old addresses still decode with `CosmosAddress.decode(address, hrp="certik")` (#169). [@takinanton](https://github.com/takinanton)
- Fix: Near and Icon address decode reject spaces, tabs and newlines, and `from hdwallet.eccs import *` no longer raises `AttributeError` (#170). [@itzzdev09](https://github.com/itzzdev09)
- Fix: Artax and BitcoinGreen P2SH prefixes, the Bitcore bech32 HRP `btx`, the Divi testnet address and WIF prefixes, and the Digitalcoin xpub version `0x0488b21e` match each node's `chainparams.cpp`; Digitalcoin xpubs from earlier versions must be exported again (#172). [@takinanton](https://github.com/takinanton)

**Closed issues:**

- [[#168](https://github.com/hdwallet-io/python-hdwallet/issues/168)] Shentu addresses still use the old certik prefix
- [[#171](https://github.com/hdwallet-io/python-hdwallet/issues/171)] Wrong prefixes for Digitalcoin Artax BitcoinGreen Bitcore and Divi testnet

**Merged pull requests:**

- [[#169](https://github.com/hdwallet-io/python-hdwallet/pull/169)] Fix: address prefix of Shentu
- [[#170](https://github.com/hdwallet-io/python-hdwallet/pull/170)] Fix: whitespace in Near & Icon addresses, star import of hdwallet.eccs
- [[#172](https://github.com/hdwallet-io/python-hdwallet/pull/172)] Fix: prefixes of Digitalcoin Artax BitcoinGreen Bitcore and Divi testnet

## [v3.9.2](https://github.com/hdwallet-io/python-hdwallet/tree/v3.9.2) (2026-12-30)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.9.1...v3.9.2)

**Fix Bugs:**

- Fix: Algorand derives the child private key on non-hardened levels too, so on paths like the default `m/44'/283'/0'/0/0` the private key and xprv control the shown address; v3.6.0 to v3.9.1 returned the parent's private key there (addresses are unchanged). Private Algorand keys stop at 19 levels; watch-only wallets reach 255 (GHSA-8v8r-m8hc-v4cw). [@amir-benamor](https://github.com/amir-benamor) [@meherett](https://github.com/meherett)
- Fix: Sui and Aptos address decode reject non-hexadecimal characters, so values like `0x` + 64 `z` or `0xzz` are no longer accepted as addresses; short Aptos forms like `0x1` still decode (GHSA-93qx-v956-p8vx). [@amir-benamor](https://github.com/amir-benamor) [@meherett](https://github.com/meherett)
- Fix: Ravencoin, Evrmore and Foxdcoin testnets use the testnet `tprv`/`tpub` extended key versions, and Ravencoin testnet the testnet WIF prefix `0xef`; testnet keys of earlier versions can still be read with `network="mainnet"` (#167). [@takinanton](https://github.com/takinanton)

**Merged pull requests:**

- [[#167](https://github.com/hdwallet-io/python-hdwallet/pull/167)] Fix: testnet key prefixes of Ravencoin Evrmore and Foxdcoin

## [v3.9.1](https://github.com/hdwallet-io/python-hdwallet/tree/v3.9.1) (2026-12-28)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.9.0...v3.9.1)

**Enhancements:**

- Update: Solana default HD is `BIP32` (was `BIP44`), as its default path `m/44'/501'/0'/0'` is hardened only and stops before the BIP44 change and address levels; the default path and addresses are unchanged. [@meherett](https://github.com/meherett)

**Fix Bugs:**

- Fix: Nano default HD is `BIP32` with path `m/44'/165'/0'`, the path Nano wallets (Ledger, Nault, Natrium) use (was `BIP44` with `m/44'/165'/0'/0/0`). Pass `m/44'/165'/0'/0/0` explicitly to reach the account of earlier versions (#163). [@dhyabi2](https://github.com/dhyabi2) [@meherett](https://github.com/meherett)
- Fix: Aptos addresses keep their leading zeros, so every address is `0x` + 64 hex characters as AIP-40 and the official SDK require (about 1 in 16 addresses was short); short addresses of earlier versions still decode (#164). [@gtsmmst](https://github.com/gtsmmst)
- Fix: derivation paths reject indexes outside `0` to `2^31 - 1`, so `m/0/2147483648` no longer silently derives the hardened child `m/0/0'` and `m/0/4294967296` raises `DerivationError` instead of `struct.error`; malformed paths such as `m////0` and `m/m/0` are rejected too (#165). [@Paramveersingh-S](https://github.com/Paramveersingh-S)

**Merged pull requests:**

- [[#164](https://github.com/hdwallet-io/python-hdwallet/pull/164)] Fix: keep the leading zeros of Aptos addresses
- [[#166](https://github.com/hdwallet-io/python-hdwallet/pull/166)] Fix: validate BIP32 derivation path index bounds and format

**Closed issues:**

- [[#163](https://github.com/hdwallet-io/python-hdwallet/issues/163)] Nano: default path m/44'/165'/0'/0/0 gives a different account than Nano wallets (m/44'/165'/0')
- [[#165](https://github.com/hdwallet-io/python-hdwallet/issues/165)] BIP32 derivation path parser silently hardens indices >= 2^31 and crashes with struct.error on overflow

## [v3.9.0](https://github.com/hdwallet-io/python-hdwallet/tree/v3.9.0) (2026-12-25)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.8.2...v3.9.0)

**New Additions:**

- Add: `SLIP39` mnemonic (SLIP-0039 Shamir's Secret-Sharing), which splits a master secret into shares with groups, thresholds and a passphrase, e.g. `SLIP39Mnemonic.from_entropy(entropy, group_threshold=2, groups="2/3,3/5", passphrase="...")`, and recovers it from any set of shares that meets the thresholds (extra shares are ignored) (#120). [@pjkundert](https://github.com/pjkundert) [@meherett](https://github.com/meherett)
- Add: `SLIP39` entropy with 128, 160, 192, 224, 256 and 512-bit strengths (shares of 20, 23, 27, 30, 33 and 59 words) (#120). [@pjkundert](https://github.com/pjkundert) [@meherett](https://github.com/meherett)
- Add: `SLIP39` seed, the recovered master secret used directly as the BIP32 seed like Trezor, so the same shares give the same addresses as a Trezor wallet; the SLIP39 passphrase is the `HDWallet` `passphrase` (#120). [@pjkundert](https://github.com/pjkundert) [@meherett](https://github.com/meherett)
- Add: `SLIP39Mnemonic.from_bip39` and `SLIP39Mnemonic.to_bip39` to back up an existing BIP39 mnemonic as SLIP39 shares and recover the same BIP39 words, which then work on every BIP39 cryptocurrency. [@meherett](https://github.com/meherett)
- Add: SLIP39 entropy, mnemonic and seed for every BIP32 cryptocurrency (all except Cardano and Monero). [@meherett](https://github.com/meherett)
- Add: CLI `generate mnemonic --client SLIP39` with `--groups`, `--group-threshold`, `--passphrase`, `--extendable`, `--iteration-exponent` and `--bip39`, and `generate seed`, `dump` and `dumps` with SLIP39 shares separated by commas or new lines. [@meherett](https://github.com/meherett)

**Dependencies:**

- Add: `shamir-mnemonic>=0.3.0,<0.4` (Trezor's SLIP-0039 reference implementation). [@meherett](https://github.com/meherett)

## [v3.8.2](https://github.com/hdwallet-io/python-hdwallet/tree/v3.8.2) (2026-12-24)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.8.1...v3.8.2)

**Fix Bugs:**

- Fix: WIF decode verifies the checksum, so a mistyped WIF raises `WIFError` instead of importing another private key, and the compressed suffix must be `0x01`. [@marco8154](https://github.com/marco8154)
- Fix: Dogecoin mainnet WIF prefix is `0x9e` (was `0xf1`, the testnet prefix) and Namecoin WIF prefix is `0xb4` (was `0x80`, Bitcoin's), as in their node software. WIFs made by earlier versions are still read with `network="testnet"` (Dogecoin) or `cryptocurrency=Bitcoin` (Namecoin) (#161). [@ahmetenesdur](https://github.com/ahmetenesdur)
- Fix: Qtum SegWit (P2WPKH, P2WSH, P2TR) addresses use the `qc` / `tq` prefix (were invalid `qc11...` / `tq11...` addresses); old addresses decode with `hrp="qc1"` or `hrp="tq1"` (#161). [@ahmetenesdur](https://github.com/ahmetenesdur)
- Fix: Electrum-V2 `segwit` mode uses compressed public keys by default, like Electrum, so its addresses match Electrum's. Pass `public_key_type="uncompressed"` for the addresses of earlier versions. [@marco8154](https://github.com/marco8154)
- Fix: SLIP-0010 nist256p1 derivation retries with `0x01 || I_R || index` when a child key is invalid, instead of silently skipping the level; secp256k1 raises `DerivationError` for such an index. [@marco8154](https://github.com/marco8154)
- Fix: a reused `HDWallet` or BIP32 HD no longer mixes the keys of the previous wallet into the next one, and imported non-root extended keys keep their depth, index and parent fingerprint after `clean_derivation`. [@marco8154](https://github.com/marco8154)
- Fix: `from_xprivate_key` and `from_xpublic_key` accept hex extended keys with `encoded=False`. [@marco8154](https://github.com/marco8154)
- Fix: Monero checksum word of German, Japanese, Russian and Spanish mnemonics matches the Monero wallet, and 15 cut-off German words are corrected (e.g. `Anba` -> `Anbau`). German and Japanese 13 and 25 word mnemonics made by earlier versions can have another checksum word. [@marco8154](https://github.com/marco8154)
- Fix: `MoneroAddress.decode` decodes integrated addresses, and `MoneroHD.sub_address` requires both `minor` and `major`. [@marco8154](https://github.com/marco8154)
- Fix: `is_valid` of Algorand, Electrum-V1 and Monero mnemonics returns `False` for a wrong checksum word or out of range words instead of raising, and `CardanoSeed` / `MoneroSeed` `is_valid` check the right lengths. [@marco8154](https://github.com/marco8154)
- Fix: `FilecoinAddress.decode` works without `address_type`, and the Base32 decode of Filecoin, Algorand, Nano, Stellar and Internet-Computer addresses rejects non-canonical (mistyped) addresses. [@gtsmmst](https://github.com/gtsmmst)
- Fix: CLI `dump --derivation HDW` is applied, `--indexes` takes comma-separated indexes (e.g. `44',0',0',0,0`), and failed commands exit with status `1`. [@marco8154](https://github.com/marco8154)
- Fix: remove a debug `print` from the Ethereum address decode. [@meherett](https://github.com/meherett)

**Merged pull requests:**

- [[#160](https://github.com/hdwallet-io/python-hdwallet/pull/160)] Fix: Filecoin decode without address_type & non-canonical Base32 addresses
- [[#162](https://github.com/hdwallet-io/python-hdwallet/pull/162)] Fix: WIF prefix of Dogecoin and Namecoin, SegWit prefix of Qtum

**Closed issues:**

- [[#161](https://github.com/hdwallet-io/python-hdwallet/issues/161)] Wrong WIF prefix of Dogecoin and Namecoin, wrong SegWit prefix of Qtum

## [v3.8.1](https://github.com/hdwallet-io/python-hdwallet/tree/v3.8.1) (2026-12-23)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.8.0...v3.8.1)

**Enhancements:**

- Update: Triangles supports BIP38, like python-bip38 v1.6.0. [@meherett](https://github.com/meherett)
- Update: supported cryptocurrencies link of the README & documentation into `https://hdwallet.io/#cryptocurrencies`. [@meherett](https://github.com/meherett)

**Fix Bugs:**

- Fix: P2TR (Taproot) addresses of about 1 of 128 public keys, whose internal or output key x coordinate starts with a zero byte, which lost that byte: the address had a 31-byte witness program (spendable by anyone) or was tweaked from 31 bytes (not derived by any other wallet). P2TR addresses made by v3.0.0 to v3.8.0 should be compared with this version, and coins on a different address moved (GHSA-66v6-5xph-wcp5). [@marco8154](https://github.com/marco8154) [@meherett](https://github.com/meherett)
- Fix: `BIP32HD.address` uses the witness version of the address type by default, so P2TR gives a version 1 (`bc1p`) address instead of a version 0 (`bc1q`) one (GHSA-66v6-5xph-wcp5). [@marco8154](https://github.com/marco8154) [@meherett](https://github.com/meherett)
- Fix: Ethereum address decode enforces the lower case letters of the EIP-55 checksum too, so a mistyped address, even one with a changed hex digit, no longer passes the checksum check; this affects every cryptocurrency with Ethereum addresses (GHSA-hpg3-2g87-c3rf). [@oxihash](https://github.com/oxihash) [@meherett](https://github.com/meherett)
- Fix: Ed25519 public keys and points (`SLIP10-Ed25519`, `-Blake2b`, `-Monero` and `Kholaw-Ed25519`) must be in the prime-order subgroup and not of small order, checked with libsodium, not only on the curve. Keys that fail are not Ed25519 public keys (e.g. Sr25519 keys) and now raise an error (GHSA-qrmp-pv6x-chv5). [@arpitjain099](https://github.com/arpitjain099) [@meherett](https://github.com/meherett)
- Fix: `generate_passphrase` uses the `secrets` module instead of `random`; entropies and mnemonics were already generated with `os.urandom` and `secrets` (GHSA-x629-xjw7-6jc3). [@RahilSahu](https://github.com/RahilSahu) [@meherett](https://github.com/meherett)

## [v3.8.0](https://github.com/hdwallet-io/python-hdwallet/tree/v3.8.0) (2026-12-22)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.7.1...v3.8.0)

**New Cryptocurrencies:**

| Name                                                 | Symbol | Coin Type | Networks  |
|:-----------------------------------------------------|:------:|:---------:|:---------:|
| [Internet-Computer](https://internetcomputer.org)    |  ICP   |    223    | `mainnet` |
| [Polkadot](https://polkadot.com)                     |  DOT   |    354    | `mainnet` |
| [Triangles](https://github.com/SamiAhmed7777/tri7)   |  TRI   |   2223    | `mainnet` |

**New Additions:**

- Add: Internet-Computer cryptocurrency with the `account-id` (default, as Trust Wallet and exchanges show it) and `principal` addresses (#48). [@meherett](https://github.com/meherett)
- Add: Polkadot cryptocurrency for Ed25519 accounts, with SS58 addresses on any network format (`0` Polkadot, `2` Kusama, `42` Substrate); Sr25519 (the Polkadot.js default) is not supported yet. [@itsm3abena](https://github.com/itsm3abena)
- Add: Triangles cryptocurrency with SLIP-0044 coin type 2223. [@SamiAhmed7777](https://github.com/SamiAhmed7777)
- Add: LNURL-Auth (LUD-05) linking key derivation. [@itsm3abena](https://github.com/itsm3abena)
- Add: SegWit addresses, message prefix and testnet to Mazacoin. [@SamiAhmed7777](https://github.com/SamiAhmed7777)
- Add: `legacy` option of Electrum-V2 (`ElectrumV2Mnemonic`, `ElectrumV2Seed`, `HDWallet` and the CLI `--legacy`), which opens mnemonics made by v3.7.1 and earlier with their old normalization. [@meherett](https://github.com/meherett)

**Fix Bugs:**

- Fix: Electrum-V2 mnemonics and passphrases are normalized like Electrum's `normalize_text` (lower case, accents removed, no spaces between CJK characters), so mnemonics with accents or CJK words give the same seed as Electrum. Some Spanish and Chinese mnemonics made by earlier versions are no longer valid; open them with `legacy=True`. [@mounirrquiba](https://github.com/mounirrquiba)
- Fix: Electrum-V2 mnemonics that are also valid BIP39 mnemonics are accepted, like Electrum does; they are still never generated. [@gtsmmst](https://github.com/gtsmmst)
- Fix: `BIP39Seed.from_mnemonic` hashes the NFKD-normalized mnemonic, as BIP39 requires. [@mounirrquiba](https://github.com/mounirrquiba)
- Fix: BIP32 rejects the invalid extended keys of test vector 5. [@mounirrquiba](https://github.com/mounirrquiba)
- Fix: Bech32 and SegWit address decoding raises an error instead of returning `None`, and P2WPKH & P2WSH decoding checks the witness version and program length. [@gtsmmst](https://github.com/gtsmmst) [@mounirrquiba](https://github.com/mounirrquiba)
- Fix: `NotImplementedError` raised instead of `NotImplemented`. [@itzzdev09](https://github.com/itzzdev09)
- Fix: `hdwallet dumps` for The-Open-Network and Tezos, and `--include` is no longer replaced by the default columns of some cryptocurrencies. [@meherett](https://github.com/meherett)

**Merged pull requests:**

- [[#137](https://github.com/hdwallet-io/python-hdwallet/pull/137)] Lnurl auth linking key
- [[#138](https://github.com/hdwallet-io/python-hdwallet/pull/138)] Add segwit, message prefix and testnet to Mazacoin
- [[#139](https://github.com/hdwallet-io/python-hdwallet/pull/139)] Raise NotImplementedError instead of NotImplemented
- [[#141](https://github.com/hdwallet-io/python-hdwallet/pull/141)] Add native Cryptographic Triangles (TRI) BIP44 wallet support
- [[#142](https://github.com/hdwallet-io/python-hdwallet/pull/142)] add: Polkadot support to HDWallet
- [[#143](https://github.com/hdwallet-io/python-hdwallet/pull/143)] Fix: accept Electrum-V2 mnemonics that are also valid BIP39 mnemonics
- [[#144](https://github.com/hdwallet-io/python-hdwallet/pull/144)] Fix: raise an error when a Bech32 or SegWit address fails to decode
- [[#145](https://github.com/hdwallet-io/python-hdwallet/pull/145)] Normalize mnemonic before computing BIP39 seed
- [[#147](https://github.com/hdwallet-io/python-hdwallet/pull/147)] Fix Electrum v2 seed normalization
- [[#148](https://github.com/hdwallet-io/python-hdwallet/pull/148)] Reject invalid BIP32 vector 5 keys
- [[#149](https://github.com/hdwallet-io/python-hdwallet/pull/149)] Validate P2WPKH and P2WSH decoding

## [v3.7.1](https://github.com/hdwallet-io/python-hdwallet/tree/v3.7.1) (2026-12-12)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.7.0...v3.7.1)

**Fix Bugs:**

- Fix: Base58 decode of characters outside the alphabet (`0`, `O`, `I`, `l`, ...), which were read as the digit -1, so a Base58Check string with an invalid character could still pass the checksum (GHSA-99pc-xw8v-8hpj). [@dhyabi2](https://github.com/dhyabi2) [@rajnisht7](https://github.com/rajnisht7)
- Fix: Nano address decode, which accepts the legacy `xrb_` prefix and rejects nonzero padding bits, like the Nano node. [@dhyabi2](https://github.com/dhyabi2)
- Fix: random BIP39 mnemonic language test, which failed when a mnemonic was valid in more than one wordlist. [@meherett](https://github.com/meherett)
- Fix: Bitcoin Cash, Bitcoin-Cash-SLP & eCash addresses in the documentation, and the missing BitcoinCash & The-Open-Network addresses in the README & documentation. [@meherett](https://github.com/meherett)

**Merged pull requests:**

- [[#134](https://github.com/hdwallet-io/python-hdwallet/pull/134)] Nano address decode: accept legacy xrb_ prefix, reject nonzero padding bits
- [[#136](https://github.com/hdwallet-io/python-hdwallet/pull/136)] Fix: Base58 decode rejects characters outside the alphabet

## [v3.7.0](https://github.com/hdwallet-io/python-hdwallet/tree/v3.7.0) (2026-12-11)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.6.1...v3.7.0)

**New Cryptocurrencies:**

| Name                                | Symbol | Coin Type |       Networks       |
|:------------------------------------|:------:|:---------:|:--------------------:|
| [Bismuth](https://bismuthcoin.org)  |  BIS   |    209    | `mainnet`, `testnet` |
| [The-Open-Network](https://ton.org) |  TON   |    607    | `mainnet`, `testnet` |

**New Additions:**

- Add: Bismuth cryptocurrency with `Bis1` mainnet & `tBis` testnet P2PKH addresses. [@alias-bitsignal](https://github.com/alias-bitsignal)
- Add: The-Open-Network cryptocurrency with `v4r2` & `v5r1` wallet addresses, bounceable and non-bounceable, on mainnet & testnet. [@itsm3abena](https://github.com/itsm3abena)
- Add: Trust Wallet client example, which generates the Trust Wallet The-Open-Network wallet (`clients/trust_wallet.py`). [@meherett](https://github.com/meherett)
- Add: test of hardened derivation from an xpublic key, which must raise an error. [@chenluyong](https://github.com/chenluyong)
- Add: CashTokens token-aware CashAddr addresses for Bitcoin Cash, with `address_type="token"` (`bitcoincash:z...`). [@hantyrram](https://github.com/hantyrram)
- Add: optional `coincurve` extra (`pip install hdwallet[coincurve]`); without it, the pure-Python `ecdsa` SLIP10-Secp256k1 backend is selected automatically. [@meherett](https://github.com/meherett)
- Add: `py.typed` marker, so type checkers treat `hdwallet` as a typed package. [@ketpatil77](https://github.com/ketpatil77)
- Add: Python 3.14 support. [@meherett](https://github.com/meherett)
- Add: Base cryptocurrency symbol. [@meherett](https://github.com/meherett)

**Enhancements:**

- Change: packaging from `setup.py` & `requirements/*.txt` to `pyproject.toml` (PEP 621), with the SPDX `MIT` license expression (PEP 639). [@meherett](https://github.com/meherett)
- Change: CI into separate tests & publish workflows; releases are published to PyPI with Trusted Publishing and to GitHub with the same files. [@meherett](https://github.com/meherett)
- Update: spec-compliant CashAddr decoding, which verifies the checksum when the prefix is omitted and rejects mixed case, wrong version bytes and wrong hash sizes. [@meherett](https://github.com/meherett)
- Update: eCash cryptocurrency configs. [@meherett](https://github.com/meherett)
- Update: documentation on Read the Docs with Ubuntu 24.04 & Python 3.13 (Sphinx 9.2), and the README donation section. [@meherett](https://github.com/meherett)
- Drop: Python 3.9 support (end-of-life since October 2025); Python 3.9 users keep receiving v3.6.1. [@meherett](https://github.com/meherett)
- Drop: unused `use_default_path` option of HDWallet. [@meherett](https://github.com/meherett)

**Fix Bugs:**

- Fix: `pip install hdwallet` failing while building coincurve, on Python 3.14, on Windows without a C compiler and with Poetry. [@meherett](https://github.com/meherett)
- Fix: invalid Stellar addresses, which were encoded with the secret seed version byte (`S...`) instead of the account ID one (`G...`). [@meherett](https://github.com/meherett)
- Fix: derivations deeper than 255, which created extended keys that couldn't be serialized; they now raise `DerivationError`. [@meherett](https://github.com/meherett)
- Fix: BitcoinCash address implementation. [@meherett](https://github.com/meherett)
- Fix: `XPublicKeyError` of `from_xpublic_key` in HDWallet. [@meherett](https://github.com/meherett)
- Fix: Electrum-V1 & V2 HD name check of address in HDWallet. [@meherett](https://github.com/meherett)
- Fix: serialize version int type. [@meherett](https://github.com/meherett)
- Fix: `keccak256` function name typo of crypto. [@meherett](https://github.com/meherett)
- Fix: missing requirements files in the source distribution, which prevented building a wheel from it. [@ketpatil77](https://github.com/ketpatil77)
- Fix: tox environments, which never installed the package and ran every environment on one interpreter. [@meherett](https://github.com/meherett)
- Fix: documentation build errors of the CLI `--indexes` option. [@meherett](https://github.com/meherett)

**Dependencies:**

- Update: `pynacl` 1.6.2,<2 package (CVE-2025-69277, GHSA-6rpw-j9vc-w2wc, GHSA-qrmp-pv6x-chv5). [@loganaden](https://github.com/loganaden) [@arpitjain099](https://github.com/arpitjain099)
- Update: `pycryptodome` 3.20,<5 package. [@itzzdev09](https://github.com/itzzdev09)
- Update: `coincurve` 20.0.0,<22 package, now an optional extra. [@Formator](https://github.com/Formator)
- Update: `cbor2` 5.6.1,<7 package. [@meherett](https://github.com/meherett)
- Update: `bip38` 1.5.1,<2 cli package (adds Bismuth). [@meherett](https://github.com/meherett)
- Update: `sphinx` 8.1.3,<10 & `furo` 2025.12.19 docs packages. [@meherett](https://github.com/meherett)
- Update: `pytest` 8.3.2,<10 tests package. [@meherett](https://github.com/meherett)

**Closed issues:**

- [[#57](https://github.com/hdwallet-io/python-hdwallet/issues/57)] Create BitcoinCash from privatekey [bitcoincash:qr...]
- [[#79](https://github.com/hdwallet-io/python-hdwallet/issues/79)] Generate public address for different account index using root public key
- [[#87](https://github.com/hdwallet-io/python-hdwallet/issues/87)] Typing issue in get_semantic and downstream consequences
- [[#92](https://github.com/hdwallet-io/python-hdwallet/issues/92)] cant generate p2wpkh address for Litecoin semantic is None
- [[#103](https://github.com/hdwallet-io/python-hdwallet/issues/103)] TON network support
- [[#113](https://github.com/hdwallet-io/python-hdwallet/issues/113)] error when installing in cmd windows
- [[#114](https://github.com/hdwallet-io/python-hdwallet/issues/114)] Is it intentional to allow deriving keys with depth over 255 that cannot be dumped?
- [[#116](https://github.com/hdwallet-io/python-hdwallet/issues/116)] Poetry install crash
- [[#121](https://github.com/hdwallet-io/python-hdwallet/issues/121)] Missing py.typed
- [[#126](https://github.com/hdwallet-io/python-hdwallet/issues/126)] Error decoding bchtest or bchreg addresses, no token support
- [[#131](https://github.com/hdwallet-io/python-hdwallet/issues/131)] Make coincurve optional (not installable on Python 3.14)

**Merged pull requests:**

- [[#124](https://github.com/hdwallet-io/python-hdwallet/pull/124)] Fix CVE-2025-69277
- [[#130](https://github.com/hdwallet-io/python-hdwallet/pull/130)] coincurve version upgrade
- [[#132](https://github.com/hdwallet-io/python-hdwallet/pull/132)] Retain typing metadata and build inputs in source distributions
- [[#133](https://github.com/hdwallet-io/python-hdwallet/pull/133)] Allow pycryptodome 4

## [v3.6.1](https://github.com/hdwallet-io/python-hdwallet/tree/v3.6.1) (2025-08-04)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.6.0...v3.6.1)

**Enhancements:**

- Update: retrieve ECC name from HD class in HDWallet. [@meherett](https://github.com/meherett)

**Fix Bugs:**

- Fix: parent-fingerprint of AlgorandHD implementation. [@meherett](https://github.com/meherett)

## [v3.6.0](https://github.com/hdwallet-io/python-hdwallet/tree/v3.6.0) (2025-07-31)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.5.1...v3.6.0)

**New Cryptocurrencies:**

| Name                     | Symbol | Coin Type | Networks  |
|:-------------------------|:------:|:---------:|:---------:|
| [Base](https://base.org) |  BASE  |    60     | `mainnet` |

**New Additions:**

- Add: Algorand foundation xHD (AlgorandHD) implementation. [@meherett](https://github.com/meherett)

**Enhancements:**

- Modify: BIP32 HD to accept custom ECC on HDWallet class. [@meherett](https://github.com/meherett)
- Change: default Algorand cryptocurrency ECC to `Kholaw-Ed25519`. [@meherett](https://github.com/meherett)

## [v3.5.1](https://github.com/hdwallet-io/python-hdwallet/tree/v3.5.1) (2025-07-20)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.4.0...v3.5.1)

**New Additions:**

- Add: `SEMANTICS`, `DEFAULT_SEMANTIC`, `DEFAUT_PATH` & `SUPPORT_BIP38` values in all cryptocurrencies. [@meherett](https://github.com/meherett)
- Add: `NAME` value in all networks. [@meherett](https://github.com/meherett)
- Add: `name_only` param for change, role, and ecc indexes on derivation. [@meherett](https://github.com/meherett)

**Enhancements:**

- Change: getting `raw` of Point to `raw_encode`. [@meherett](https://github.com/meherett)
- Modify: ECC implementation for `HDWDerivation`. [@meherett](https://github.com/meherett)
- Modify: return language value & `from_entropy` funcs of all Mnemonics. [@meherett](https://github.com/meherett)
- Refactor: renamed `ecc` to `eccs`. [@meherett](https://github.com/meherett)
- Refactor: renamed `const` to `consts`. [@meherett](https://github.com/meherett)

**Fix Bugs:**

- Fix: `version` of CardanoHD `root_xprivate_key` & `xprivate_key` functions. [@meherett](https://github.com/meherett)
- Fix: Unknown arg name for all Seed `from_mnemonic` functions. [@meherett](https://github.com/meherett)
- Fix: `from_index` function setup of `CustomDerivation`. [@meherett](https://github.com/meherett)
- Fix: `public_key_type` of Electrum-V2 HD segwit-address. [@meherett](https://github.com/meherett)

## [v3.4.0](https://github.com/hdwallet-io/python-hdwallet/tree/v3.4.0) (2025-03-15)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.3.0...v3.4.0)

**New Cryptocurrencies:**

| Name                                      | Symbol | Coin Type | Networks  |
|:------------------------------------------|:------:|:---------:|:---------:|
| [Neutron](https://github.com/neutron-org) |  NTRN  |    118    | `mainnet` |

**New Additions:**

- Add: `is_valid` function for validating entropies & seeds hex string. [@meherett](https://github.com/meherett)
- Add: `is_valid_key` function for validating extended(x)-keys string. [@meherett](https://github.com/meherett)

**Fix Bugs:**

- Fix: Phantom client base58 encode of Solana. [@meherett](https://github.com/meherett)

## [v3.3.0](https://github.com/hdwallet-io/python-hdwallet/tree/v3.3.0) (2025-02-16)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.2.3...v3.3.0)

**New Cryptocurrencies:**

| Name                                    | Symbol | Coin Type | Networks  |
|:----------------------------------------|:------:|:---------:|:---------:|
| [dYdX](https://github.com/dydxprotocol) |  DYDX  | 22000118  | `mainnet` |

**Improvements:**

- Add: SLIP-0044 coin types on single file. [@meherett](https://github.com/meherett)
- Update: All cryptocurrencies coin-type into SLIP44. [@meherett](https://github.com/meherett)
- Modify: Both `eCash` & `e-Gulden` class names. [@meherett](https://github.com/meherett)

**Fix Bugs:**

- Fix: Osmosis coin-type into `10000118` value. [@meherett](https://github.com/meherett)

## [v3.2.3](https://github.com/hdwallet-io/python-hdwallet/tree/v3.2.3) (2025-01-14)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.2.1...v3.2.3)

**Improvements:**

- Update: The HDWDerivation `ecc` parameter now accepts an ECC instance. [@meherett](https://github.com/meherett)
- Drop: List items are converted into a string in case of an exception. [@meherett](https://github.com/meherett)

**Fix Bugs:**

- Fix: HDWDerivation `ecc` constant value on clean. [@meherett](https://github.com/meherett)
- Fix: ECC parameter instant checker on HDWDerivation. [@meherett](https://github.com/meherett)

## [v3.2.1](https://github.com/hdwallet-io/python-hdwallet/tree/v3.2.1) (2025-01-08)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.2.0...v3.2.1)

**Fix Bugs:**

- Fix: import SeedError exception on Cardano seed. [@meherett](https://github.com/meherett)

## [v3.2.0](https://github.com/hdwallet-io/python-hdwallet/tree/v3.2.0) (2024-12-15)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.1.0...v3.2.0)

**Improvements:**

- Modify default address assignment to align with HD wallet standards and semantic configurations. [@meherett](https://github.com/meherett)
- Set default Electrum V1 and V2 HD's wif_prefix into `Bitcoin.NETWORKS.MAINNET.WIF_PREFIX`. [@meherett](https://github.com/meherett)

**Fix Bugs:**

- Fix: WIF value return funcs of BIP32, Electrum-V1 & Electrum-V2 HD's. [@meherett](https://github.com/meherett)
- Fix: Tezos address return function. [@meherett](https://github.com/meherett)

**Closed issues:**

- Fix: use default HD class issue #107

## [v3.1.0](https://github.com/hdwallet-io/python-hdwallet/tree/v3.1.0) (2024-12-13)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.0.1...v3.1.0)

**New Additions:**

- Add `WIFError` class on exception. [@meherett](https://github.com/meherett)
- Add more const values for `SLIP10_SECP256K1_CONST`. [@meherett](https://github.com/meherett)
  - PRIVATE_KEY_UNCOMPRESSED_PREFIX=0x00, 
  - PRIVATE_KEY_COMPRESSED_PREFIX=0x01 
  - CHECKSUM_BYTE_LENGTH=4

**Enhancements:**

- Upgrade Wallet Import Format (WIF) implementations of all functions. [@meherett](https://github.com/meherett)
- Update `from_wif`, `root_wif`, and `wif` of BIP32 HD functions. [@meherett](https://github.com/meherett)
- Update `from_wif`, `master_wif`, and `wif` of Electrum-V1 HD functions. [@meherett](https://github.com/meherett)
- Update `master_wif`, and `wif` of Electrum-V2 HD functions. [@meherett](https://github.com/meherett)
- Update `master_wif`, `root_wif`, and `wif` of maine HDWallet functions. [@meherett](https://github.com/meherett)
- Moved `get_checksum` function from wif.py into crypto.py. [@meherett](https://github.com/meherett)

**Fix Bugs:**

- Fix Cardano testnet network extended versions. [@meherett](https://github.com/meherett)

**Merge pull requests:**

- Fix bitcoin-cash regtest config #104 ([@amikingo](https://github.com/amikingo))

## [v3.0.1](https://github.com/hdwallet-io/python-hdwallet/tree/v3.0.1) (2024-11-27)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v3.0.0...v3.0.1)

**Improvements:**

- Include a Source link in our PyPI metadata, pointing directly to this repository. [@meherett](https://github.com/meherett)

## [v3.0.0](https://github.com/hdwallet-io/python-hdwallet/tree/v3.0.0) (2024-11-26)

[Full Changelog](https://github.com/hdwallet-io/python-hdwallet/compare/v2.2.1...v3.0.0)

We are pleased to announce the release of **python-hdwallet v3.0.0**, a comprehensive update introducing new standards, enhanced functionality, and expanded support for diverse blockchain ecosystems.

**New Features:**

- Full support for entropy generation and mnemonic phrase creation for: `Algorand`, `Electrum-V1`, `Electrum-V2`, `Monero`
-  Add new Elliptic Curve Cryptography's (ECCs): `Kholaw-Ed25519`, `SLIP10-Ed25519`, `SLIP10-Ed25519-Blake2b`, `SLIP10-Ed25519-Monero`, `SLIP10-Nist256p1` algorithms.
- Add support for seed generation specific to: `Algorand`, `Cardano`,  `Electrum-V1`, `Electrum-V2`, `Monero`
- Extended support for Hierarchical Deterministic structures, including: `BIP86`, `Cardano`, `Electrum-V1`, `Electrum-V2`, `Monero`
- Support for advanced derivations: `BIP86`, `CIP1852`, `Electrum`, `Monero`, `HDW (Our own derivation method)` 
- Comprehensive support for generating addresses across a wide range of protocols and formats: `Algorand`, `Aptos`, `Avalanche`, `Cardano`, `Cosmos`, `EOS`, `Ergo`, `Ethereum`, `Filecoin`, `Harmony`, `Icon`, `Injective`, `Monero`, `MultiversX`, `Nano`, `Near`, `Neo`, `OKT-Chain`, `P2TR`, `Ripple`, `Solana`, `Stellar`, `Sui`, `Tezos`, `Tron`, `XinFin`, `Zilliqa`
- BIP38: Secure, password-protected private key handling

**New Cryptocurrencies:**

With the integration of multiple Elliptic Curve Cryptography (ECC) algorithms, we have significantly expanded our support, enabling enhanced compatibility and functionality for a wide range of cryptocurrencies.

<details>
  <summary>See more</summary><br/>


| Name             | Symbol | Coin Type |             Networks             |
|:-----------------|:------:|:---------:|:--------------------------------:|
| Adcoin           |  ACC   |    161    |            `mainnet`             |
| Akash-Network    |  AKT   |    118    |            `mainnet`             |
| Algorand         |  ALGO  |    283    |            `mainnet`             |
| Aptos            |  APT   |    637    |            `mainnet`             |
| Arbitrum         |  ARB   |    60     |            `mainnet`             |
| Avalanche        |  AVAX  |   9000    |            `mainnet`             |
| Avian            |  AVN   |    921    |            `mainnet`             |
| Axelar           |  AXL   |    118    |            `mainnet`             |
| Band-Protocol    |  BAND  |    494    |            `mainnet`             |
| Binance          |  BNB   |    714    |            `mainnet`             |
| Bitcoin-Atom     |  BCA   |    185    |            `mainnet`             |
| Bitcoin-Cash-SLP |  SLP   |    145    |       `mainnet`, `testnet`       |
| Bitcoin-Green    |  BITG  |    222    |            `mainnet`             |
| Bitcoin-Private  |  BTCP  |    183    |       `mainnet`, `testnet`       |
| Cardano          |  ADA   |   1815    |       `mainnet`, `testnet`       |
| Celo             |  CELO  |   52752   |            `mainnet`             |
| Chihuahua        |  HUA   |    118    |            `mainnet`             |
| Cosmos           |  ATOM  |    118    |            `mainnet`             |
| DeepOnion        | ONION  |    305    |            `mainnet`             |
| Divi             |  DIVI  |    301    |       `mainnet`, `testnet`       |
| eCash            |  XEC   |    145    |       `mainnet`, `testnet`       |
| E-coin           |  ECN   |    115    |            `mainnet`             |
| e-Gulden         |  EFL   |    78     |            `mainnet`             |
| EOS              |  EOS   |    194    |            `mainnet`             |
| Ergo             |  ERG   |    429    |       `mainnet`, `testnet`       |
| Evrmore          |  EVR   |    175    |       `mainnet`, `testnet`       |
| Fantom           |  FTM   |    60     |            `mainnet`             |
| Fetch.ai         |  FET   |    118    |            `mainnet`             |
| Filecoin         |  FIL   |    461    |            `mainnet`             |
| Firo             |  FIRO  |    136    |            `mainnet`             |
| Foxdcoin         |  FOXD  |    175    |       `mainnet`, `testnet`       |
| Harmony          |  ONE   |   1023    |            `mainnet`             |
| Horizen          |  ZEN   |    121    |            `mainnet`             |
| Huobi-Token      |   HT   |    553    |            `mainnet`             |
| Icon             |  ICX   |    74     |            `mainnet`             |
| Injective        |  INJ   |    60     |            `mainnet`             |
| InsaneCoin       |  INSN  |    68     |            `mainnet`             |
| IRISnet          |  IRIS  |    566    |            `mainnet`             |
| Kava             |  KAVA  |    459    |            `mainnet`             |
| Landcoin         |  LDCN  |    63     |            `mainnet`             |
| Metis            | METIS  |    60     |            `mainnet`             |
| Monero           |  XMR   |    128    | `mainnet`, `stagenet`, `testnet` |
| Monk             |  MONK  |    214    |            `mainnet`             |
| MultiversX       |  EGLD  |    508    |            `mainnet`             |
| Nano             |  XNO   |    165    |            `mainnet`             |
| Near             |  NEAR  |    397    |            `mainnet`             |
| Neo              |  NEO   |    888    |            `mainnet`             |
| Nine-Chronicles  |  NCG   |    567    |            `mainnet`             |
| OKT-Chain        |  OKT   |    996    |            `mainnet`             |
| Onix             |  ONX   |    174    |            `mainnet`             |
| Ontology         |  ONT   |   1024    |            `mainnet`             |
| Optimism         |   OP   |    60     |            `mainnet`             |
| Osmosis          |  OSMO  |    118    |            `mainnet`             |
| Particl          |  PART  |    44     |            `mainnet`             |
| Pi-Network       |   PI   |  314159   |            `mainnet`             |
| Polygon          | MATIC  |    60     |            `mainnet`             |
| PoSW-Coin        |  POSW  |    47     |            `mainnet`             |
| Ripple           |  XRP   |    144    |            `mainnet`             |
| Ritocoin         |  RITO  |   19169   |            `mainnet`             |
| Secret           |  SCRT  |    529    |            `mainnet`             |
| Shentu           |  CTK   |    118    |            `mainnet`             |
| Solana           |  SOL   |    501    |            `mainnet`             |
| Stafi            |  FIS   |    907    |            `mainnet`             |
| Stellar          |  XLM   |    148    |            `mainnet`             |
| Sui              |  SUI   |    784    |            `mainnet`             |
| Terra            |  LUNA  |    330    |            `mainnet`             |
| Tezos            |  XTZ   |   1729    |            `mainnet`             |
| Theta            | THETA  |    500    |            `mainnet`             |
| TWINS            | TWINS  |    970    |       `mainnet`, `testnet`       |
| VeChain          |  VET   |    818    |            `mainnet`             |
| Verge            |  XVG   |    77     |            `mainnet`             |
| Voxels           |  VOX   |    129    |            `mainnet`             |
| Wagerr           |  WGR   |     0     |            `mainnet`             |
| Zetacoin         |  ZET   |    719    |            `mainnet`             |
| Zilliqa          |  ZIL   |    313    |            `mainnet`             |
| ZooBC            |  ZBC   |    883    |            `mainnet`             |

</details>

**Enhancements:**

- Derivation Path Ranges For Dumps: The derivation path supports ranges defined directly in the string format. For example:
    - A path like `m/0-2` will be automatically unrolled into:
      ```
      m/0
      m/1
      m/2
      ```
  - Tuple-Based Ranges: Tuples can be passed directly to the derivation function for dynamic and programmatic control. For instance:
    ```python
    BIP44Derivation(address=(0, 2))
    ```
    This will generate the derivation paths for accounts `m/44'/0'/0'/0/0` through `m/44'/0'/0'/0/2` inclusively.
      ```
      m/44'/0'/0'/0/0
      m/44'/0'/0'/0/1
      m/44'/0'/0'/0/2
      ```
- Modify BIP32 name into Custom derivation.

**Closed issues:**

- Support Uncompressed addresses for SLIP10-Secp256k1 ECC #58 #50 
- Add BIP86 Hierarchical Deterministic and P2RT Address for Bitcoin and Qtum #27 #84 
- Add BIP84 Hierarchical Deterministic for Litecoin #78
- Add new cryptocurrencies #45 #76  #83

This release marks a significant milestone in delivering a robust, versatile tool for developers and blockchain enthusiasts. For more https://hdwallet.readthedocs.io
