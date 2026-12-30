"""Compatibility adapters for frozen CKA Phase V and DKA Phase I architectures."""

from .cka_dka_adapters import (
    build_cka_descriptor,
    build_dka_descriptor,
    register_cka_validators,
    register_dka_validators,
    build_federated_cka_dka_registry,
)

__all__ = [
    "build_cka_descriptor",
    "build_dka_descriptor",
    "register_cka_validators",
    "register_dka_validators",
    "build_federated_cka_dka_registry",
]
