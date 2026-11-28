"""Tests for encrypted bank account & PII profiles, masked summaries, and financial redaction."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from savage_keys import (
    BankAccountRecord,
    BankAddress,
    FinancialVault,
    GovernanceViolationError,
    KeyringVault,
    PIIProfileRecord,
    is_valid_aba_checksum,
    redact_financial_text,
)
from savage_keys.cli import main


def _make_vault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> KeyringVault:
    monkeypatch.setenv("SAVAGE_VAULT_MASTER_KEY", "unit-test-master-key")
    return KeyringVault(
        service="savage-money-test",
        os_secrets_dir=tmp_path / "os_secrets",
        shared_vault_dir=tmp_path / "shared_vault",
        use_os_native=False,
        allow_env=False,
    )


def test_bank_account_encrypted_and_never_open_text_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = _make_vault(tmp_path, monkeypatch)
    fv = FinancialVault(vault)

    rec = BankAccountRecord(
        account_id="x-money-checking",
        account_label="X Money Treasury",
        institution_type="fintech",
        bank_name="Cross River Bank",
        bank_address=BankAddress(
            line1="885 Teaneck Road",
            city="Teaneck",
            state="NJ",
            postal_code="07666",
        ),
        ach_routing_number="021214891",
        wire_routing_number="021000021",
        account_number="998877665544",
        swift_bic="CRVBUS33XXX",
        account_holder_name="FABL FORGE LLC",
        currency="USD",
    )

    assert is_valid_aba_checksum("021000021")
    res = fv.set_bank_account(rec)
    assert res["ok"] is True

    # Ensure raw vault & index files contain NO plaintext bank details.
    vault_raw = (tmp_path / "os_secrets" / "vault.enc.json").read_text(encoding="utf-8")
    index_raw = (tmp_path / "os_secrets" / "financial_index.json").read_text(encoding="utf-8")
    for raw_blob in (vault_raw, index_raw):
        for secret_str in (
            "Cross River Bank",
            "885 Teaneck Road",
            "07666",
            "021214891",
            "021000021",
            "998877665544",
            "CRVBUS33XXX",
            "FABL FORGE LLC",
        ):
            assert secret_str not in raw_blob

    summary = fv.get_bank_account_masked("x-money-checking")
    assert summary is not None
    assert summary["has_bank_name"] is True
    assert summary["has_bank_address"] is True
    assert summary["ach_routing_masked"] == "*****4891"
    assert summary["wire_routing_masked"] == "*****0021"
    assert summary["account_number_masked"] == "********5544"
    assert summary["swift_bic_masked"] == "*********XX"

    # AI governance defaults to deny -> reveal fails loudly even with human_approved=False.
    with pytest.raises(GovernanceViolationError):
        fv.reveal_bank_account("x-money-checking")

    # Explicit human CLI/workflow reveal succeeds when approved.
    revealed = fv.reveal_bank_account(
        "x-money-checking",
        human_approved=True,
        bypass_ai_policy_for_human_cli=True,
    )
    assert revealed.ach_routing_number == "021214891"
    assert revealed.wire_routing_number == "021000021"
    assert revealed.swift_bic == "CRVBUS33XXX"
    assert revealed.bank_address.line1 == "885 Teaneck Road"


def test_pii_profile_encrypted_masked_and_redacted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = _make_vault(tmp_path, monkeypatch)
    fv = FinancialVault(vault)

    pii = PIIProfileRecord(
        profile_id="fabl-forge-llc",
        profile_type="business",
        full_legal_name="Jane Doe",
        business_name="FABL FORGE LLC",
        email="owner@fablforge.example",
        phone="555-867-5309",
        physical_address="123 Main St, Austin, TX 78701",
        ssn_or_ein="12-3456789",
        gov_id_type="passport",
        gov_id_number="P98765432",
    )
    res = fv.set_pii_profile(pii)
    assert res["ok"] is True

    index_raw = (tmp_path / "os_secrets" / "financial_index.json").read_text(encoding="utf-8")
    for sensitive in (
        "Jane Doe",
        "FABL FORGE LLC",
        "owner@fablforge.example",
        "555-867-5309",
        "123 Main St",
        "12-3456789",
        "P98765432",
    ):
        assert sensitive not in index_raw

    masked = fv.get_pii_profile_masked("fabl-forge-llc")
    assert masked is not None
    assert masked["has_business_name"] is True
    assert masked["ssn_or_ein_masked"] == "******6789"
    assert masked["gov_id_masked"] == "*****5432"

    with pytest.raises(GovernanceViolationError):
        fv.reveal_pii_profile("fabl-forge-llc")

    sensitive_vals = fv.collect_sensitive_values()
    dirty = "Send EIN: 12-3456789 and routing: 021000021 for FABL FORGE LLC (SSN 123-45-6789)"
    clean = redact_financial_text(dirty, sensitive_vals)
    assert "12-3456789" not in clean
    assert "FABL FORGE LLC" not in clean
    assert "123-45-6789" not in clean
    assert "021000021" not in clean


def test_cli_bank_and_pii_stdin_and_masked_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SAVAGE_VAULT_MASTER_KEY", "cli-test-master-key")
    monkeypatch.setenv("APPDATA", str(tmp_path / "appdata"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))

    bank_payload = {
        "bank_name": "Wise US Inc",
        "bank_address": {"line1": "30 W 26th St", "city": "New York", "state": "NY", "postal_code": "10010"},
        "ach_routing_number": "084009519",
        "wire_routing_number": "026073150",
        "account_number": "831000112233",
        "swift_bic": "CMFGUS33",
    }
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(bank_payload)))
    rc = main(
        [
            "--service",
            "savage-money-cli",
            "--no-native",
            "bank",
            "set",
            "wise-usd",
            "--stdin",
        ]
    )
    assert rc == 0
    capsys.readouterr()

    rc = main(["--service", "savage-money-cli", "--no-native", "bank", "list"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "084009519" not in out
    assert "026073150" not in out
    assert "831000112233" not in out
    assert "Wise US Inc" not in out
    assert "CMFGUS33" not in out
    assert "****2233" in out

    # Without --human-approved, --reveal fails closed.
    rc = main(["--service", "savage-money-cli", "--no-native", "bank", "show", "wise-usd", "--reveal"])
    assert rc == 1
    capsys.readouterr()
