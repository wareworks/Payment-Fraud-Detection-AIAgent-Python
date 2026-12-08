from importlib import import_module

import pytest


@pytest.mark.parametrize(
    "module_name",
    [
        "fraud_detection",
        "fraud_detection.domain",
        "fraud_detection.application",
        "fraud_detection.ports.inbound",
        "fraud_detection.ports.outbound",
        "fraud_detection.adapters.inbound",
        "fraud_detection.adapters.outbound",
    ],
)
def test_architecture_packages_are_importable(module_name: str) -> None:
    import_module(module_name)
