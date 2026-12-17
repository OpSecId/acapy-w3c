import pytest

from acapy_w3c.specs import vc_di_ecdsa, vc_di_eddsa  # noqa: F401
from acapy_w3c.specs.vc_data_integrity.v1_0 import algorithms


class Suite:
    def __init__(self, name, proof_type=None):
        self.name = name
        if proof_type:
            self.proof_type = proof_type


@pytest.fixture
def registry(monkeypatch):
    monkeypatch.setattr(algorithms, "CRYPTOSUITES", dict(algorithms.CRYPTOSUITES))
    monkeypatch.setattr(algorithms, "PROOF_TYPES", dict(algorithms.PROOF_TYPES))
    return algorithms


def test_registered_suites():
    assert {
        "eddsa-rdfc-2022",
        "eddsa-jcs-2022",
        "Ed25519Signature2020",
        "ecdsa-rdfc-2019",
        "ecdsa-jcs-2019",
        "ecdsa-sd-2023",
    } <= set(algorithms.CRYPTOSUITES)
    assert set(algorithms.PROOF_TYPES) == {"Ed25519Signature2020"}


def test_register_and_instantiate(registry):
    suite = Suite("test-suite-2026")
    registry.register(suite)
    options = {"type": "DataIntegrityProof", "cryptosuite": "test-suite-2026"}
    assert registry.instantiate_cryptosuite(options) is suite


def test_register_own_proof_type(registry):
    suite = Suite("TestSignature2026", proof_type="TestSignature2026")
    registry.register(suite)
    assert registry.PROOF_TYPES["TestSignature2026"] is suite
    assert registry.instantiate_cryptosuite({"type": "TestSignature2026"}) is suite
    # Not reachable as a DataIntegrityProof cryptosuite
    options = {"type": "DataIntegrityProof", "cryptosuite": "TestSignature2026"}
    assert registry.instantiate_cryptosuite(options) is None


def test_register_same_instance_again(registry):
    suite = Suite("test-suite-2026")
    registry.register(suite)
    registry.register(suite)
    assert registry.CRYPTOSUITES["test-suite-2026"] is suite


def test_register_duplicate_name(registry):
    existing = registry.CRYPTOSUITES["eddsa-rdfc-2022"]
    with pytest.raises(ValueError, match="eddsa-rdfc-2022"):
        registry.register(Suite("eddsa-rdfc-2022"))
    assert registry.CRYPTOSUITES["eddsa-rdfc-2022"] is existing


def test_register_duplicate_proof_type(registry):
    existing = registry.PROOF_TYPES["Ed25519Signature2020"]
    with pytest.raises(ValueError, match="Ed25519Signature2020"):
        registry.register(Suite("other-2026", proof_type="Ed25519Signature2020"))
    assert registry.PROOF_TYPES["Ed25519Signature2020"] is existing
    assert "other-2026" not in registry.CRYPTOSUITES
