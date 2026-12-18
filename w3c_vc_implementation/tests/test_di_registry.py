from pathlib import Path

import pytest

from w3c_vc_implementation.specs import vc_di_ecdsa, vc_di_eddsa  # noqa: F401
from w3c_vc_implementation.specs.vc_data_integrity.v1_0 import algorithms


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


def readme_cryptosuites():
    """The cryptosuite names in the README's registered cryptosuites table."""
    readme = (Path(__file__).parents[2] / "README.md").read_text()
    header = "| Cryptosuite | Proof type |"
    lines = readme[readme.index(header) :].splitlines()[2:]
    names = []
    for line in lines:
        if not line.startswith("|"):
            break
        names.append(line.split("|")[1].strip().strip("`"))
    return names


def test_readme_lists_registered_suites():
    assert sorted(readme_cryptosuites()) == sorted(algorithms.CRYPTOSUITES)


def test_readme_proof_types_and_key_types():
    readme = (Path(__file__).parents[2] / "README.md").read_text()
    for name, suite in algorithms.CRYPTOSUITES.items():
        row = next(
            line for line in readme.splitlines() if line.startswith(f"| `{name}` |")
        )
        cells = [cell.strip().strip("`") for cell in row.split("|")[1:-1]]
        assert cells[1] == algorithms.proof_type_of(suite)
        assert cells[4] == ", ".join(getattr(suite, "key_types", ("Ed25519",)))
        sd = getattr(suite, "selective_disclosure", False)
        assert cells[5] == ("yes" if sd else "no")
