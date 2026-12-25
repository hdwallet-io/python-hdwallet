#!/usr/bin/env python3

from typing import Type

from hdwallet.entropies import (
    ENTROPIES, IEntropy, SLIP39Entropy, SLIP39_ENTROPY_STRENGTHS
)

data = {
    "name": "SLIP39",
    "entropy": "b66022fff8b6322f8b8fa444d6d097457b6b9e7bb05add5b75f9c827df7bd3b6",
    "strength": SLIP39_ENTROPY_STRENGTHS.TWO_HUNDRED_FIFTY_SIX
}

SLIP39EntropyClass: Type[IEntropy] = ENTROPIES.entropy(data["name"])

slip39_entropy_class = SLIP39EntropyClass(data["entropy"])
slip39_entropy = SLIP39Entropy(data["entropy"])

print(
    slip39_entropy_class.entropy() == slip39_entropy.entropy() == data["entropy"],
    slip39_entropy_class.name() == slip39_entropy.name() == data["name"],
    slip39_entropy_class.strength() == slip39_entropy.strength() == data["strength"],
    SLIP39EntropyClass.is_valid_strength(data["strength"]),
    SLIP39Entropy.strengths == [128, 160, 192, 224, 256, 512]
)

print("Generated SLIP39 Entropy:", SLIP39Entropy.generate(strength=data["strength"]))
