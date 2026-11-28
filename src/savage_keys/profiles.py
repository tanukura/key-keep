"""Encrypted bank account & PII profile storage with non-open-text masked summaries."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .aead import validate_key_name
from .governance import GovernanceViolationError, authorize_ai_credential_use
from .metadata import CredentialPolicyStore
from .store import KeyringVault

BANK_KEY_PREFIX = "bank."
PII_KEY_PREFIX = "pii."

_SLUG_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_ABA_ROUTING_RE = re.compile(r"^\d{9}$")
_SWIFT_BIC_RE = re.compile(r"^[A-Z]{6}[A-Z0-9]{2}([A-Z0-9]{3})?$")


def validate_profile_id(profile_id: str) -> str:
    """Validate a bank account or PII profile slug."""
    clean = profile_id.strip()
    if not clean or ".." in clean or not _SLUG_RE.match(clean):
        raise ValueError(
            f"Invalid profile id {profile_id!r}: use 1-64 chars of [A-Za-z0-9._-]"
        )
    return clean


def validate_routing_number(routing: str, *, kind: str = "routing") -> str:
    """Normalize and validate a 9-digit US ABA routing number (ACH or Wire)."""
    digits = re.sub(r"[\s-]+", "", routing.strip())
    if not _ABA_ROUTING_RE.match(digits):
        raise ValueError(f"Invalid {kind} routing number: expected exactly 9 digits")
    return digits


def is_valid_aba_checksum(routing: str) -> bool:
    """Return True if a 9-digit routing number satisfies the ABA Mod-10 checksum."""
    if not _ABA_ROUTING_RE.match(routing):
        return False
    d = [int(ch) for ch in routing]
    total = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])
    return total % 10 == 0


def validate_swift_bic(bic: str) -> str:
    """Normalize and validate an 8- or 11-character ISO 9362 SWIFT/BIC code."""
    clean = re.sub(r"\s+", "", bic.strip().upper())
    if not _SWIFT_BIC_RE.match(clean):
        raise ValueError("Invalid SWIFT/BIC code: expected 8 or 11 alphanumeric characters")
    return clean


def mask_tail(value: str | None, *, visible: int = 4) -> str | None:
    """Return a masked representation showing at most the trailing ``visible`` chars."""
    if not value:
        return None
    clean = value.strip()
    if not clean:
        return None
    if len(clean) <= visible:
        return "*" * len(clean)
    return ("*" * (len(clean) - visible)) + clean[-visible:]


@dataclass(frozen=True)
class BankAddress:
    """Structured bank physical/wire address (stored encrypted, never open-text)."""

    line1: str = ""
    line2: str = ""
    city: str = ""
    state: str = ""
    postal_code: str = ""
    country: str = "US"

    def to_dict(self) -> dict[str, str]:
        return {
            "line1": self.line1.strip(),
            "line2": self.line2.strip(),
            "city": self.city.strip(),
            "state": self.state.strip(),
            "postal_code": self.postal_code.strip(),
            "country": (self.country or "US").strip(),
        }

    @classmethod
    def from_raw(cls, raw: BankAddress | dict[str, Any] | str | None) -> BankAddress:
        if raw is None:
            return cls()
        if isinstance(raw, BankAddress):
            return raw
        if isinstance(raw, str):
            return cls(line1=raw.strip())
        if isinstance(raw, dict):
            return cls(
                line1=str(raw.get("line1") or ""),
                line2=str(raw.get("line2") or ""),
                city=str(raw.get("city") or ""),
                state=str(raw.get("state") or ""),
                postal_code=str(raw.get("postal_code") or ""),
                country=str(raw.get("country") or "US"),
            )
        raise ValueError(f"Unsupported bank_address type: {type(raw).__name__}")

    @property
    def is_present(self) -> bool:
        return any(
            bool(x.strip())
            for x in (self.line1, self.line2, self.city, self.state, self.postal_code)
        )

    def sensitive_strings(self) -> list[str]:
        parts = [self.line1.strip(), self.line2.strip(), self.postal_code.strip()]
        full = ", ".join(
            p
            for p in (self.line1.strip(), self.line2.strip(), self.city.strip(), self.state.strip(), self.postal_code.strip())
            if p
        )
        if full:
            parts.append(full)
        return [p for p in parts if len(p) >= 4]


@dataclass(frozen=True)
class BankAccountRecord:
    """Sensitive bank & payment rail record stored encrypted in KeyringVault."""

    account_id: str
    account_label: str = ""
    institution_type: str = "bank"
    bank_name: str = ""
    bank_address: BankAddress = field(default_factory=BankAddress)
    ach_routing_number: str | None = None
    wire_routing_number: str | None = None
    account_number: str = ""
    swift_bic: str | None = None
    iban: str | None = None
    account_holder_name: str | None = None
    currency: str = "USD"
    notes: str | None = None

    def normalized(self) -> BankAccountRecord:
        clean_id = validate_profile_id(self.account_id)
        ach = (
            validate_routing_number(self.ach_routing_number, kind="ACH")
            if self.ach_routing_number and self.ach_routing_number.strip()
            else None
        )
        wire = (
            validate_routing_number(self.wire_routing_number, kind="wire")
            if self.wire_routing_number and self.wire_routing_number.strip()
            else None
        )
        swift = (
            validate_swift_bic(self.swift_bic)
            if self.swift_bic and self.swift_bic.strip()
            else None
        )
        acct_num = re.sub(r"[\s-]+", "", self.account_number.strip()) if self.account_number else ""
        iban_clean = re.sub(r"\s+", "", self.iban.strip().upper()) if self.iban and self.iban.strip() else None
        return BankAccountRecord(
            account_id=clean_id,
            account_label=(self.account_label or clean_id).strip(),
            institution_type=(self.institution_type or "bank").strip(),
            bank_name=self.bank_name.strip(),
            bank_address=BankAddress.from_raw(self.bank_address),
            ach_routing_number=ach,
            wire_routing_number=wire,
            account_number=acct_num,
            swift_bic=swift,
            iban=iban_clean,
            account_holder_name=self.account_holder_name.strip() if self.account_holder_name else None,
            currency=(self.currency or "USD").strip().upper(),
            notes=self.notes.strip() if self.notes else None,
        )

    def to_dict(self) -> dict[str, Any]:
        rec = self.normalized()
        return {
            "account_id": rec.account_id,
            "account_label": rec.account_label,
            "institution_type": rec.institution_type,
            "bank_name": rec.bank_name,
            "bank_address": rec.bank_address.to_dict(),
            "ach_routing_number": rec.ach_routing_number,
            "wire_routing_number": rec.wire_routing_number,
            "account_number": rec.account_number,
            "swift_bic": rec.swift_bic,
            "iban": rec.iban,
            "account_holder_name": rec.account_holder_name,
            "currency": rec.currency,
            "notes": rec.notes,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> BankAccountRecord:
        return cls(
            account_id=str(raw.get("account_id") or ""),
            account_label=str(raw.get("account_label") or ""),
            institution_type=str(raw.get("institution_type") or "bank"),
            bank_name=str(raw.get("bank_name") or ""),
            bank_address=BankAddress.from_raw(raw.get("bank_address")),
            ach_routing_number=raw.get("ach_routing_number"),
            wire_routing_number=raw.get("wire_routing_number"),
            account_number=str(raw.get("account_number") or ""),
            swift_bic=raw.get("swift_bic"),
            iban=raw.get("iban"),
            account_holder_name=raw.get("account_holder_name"),
            currency=str(raw.get("currency") or "USD"),
            notes=raw.get("notes"),
        ).normalized()

    def to_masked_summary(self) -> dict[str, Any]:
        """Return strictly non-open-text metadata safe for status views & AI context."""
        rec = self.normalized()
        return {
            "account_id": rec.account_id,
            "account_label": rec.account_label,
            "institution_type": rec.institution_type,
            "currency": rec.currency,
            "has_bank_name": bool(rec.bank_name),
            "has_bank_address": rec.bank_address.is_present,
            "has_ach_routing": bool(rec.ach_routing_number),
            "ach_routing_masked": mask_tail(rec.ach_routing_number, visible=4),
            "ach_routing_aba_checksum_ok": (
                is_valid_aba_checksum(rec.ach_routing_number) if rec.ach_routing_number else None
            ),
            "has_wire_routing": bool(rec.wire_routing_number),
            "wire_routing_masked": mask_tail(rec.wire_routing_number, visible=4),
            "wire_routing_aba_checksum_ok": (
                is_valid_aba_checksum(rec.wire_routing_number) if rec.wire_routing_number else None
            ),
            "has_account_number": bool(rec.account_number),
            "account_number_masked": mask_tail(rec.account_number, visible=4),
            "has_swift_bic": bool(rec.swift_bic),
            "swift_bic_masked": mask_tail(rec.swift_bic, visible=2),
            "has_iban": bool(rec.iban),
            "iban_masked": mask_tail(rec.iban, visible=4),
            "has_account_holder_name": bool(rec.account_holder_name),
        }

    def sensitive_strings(self) -> list[str]:
        """Return all raw sensitive strings for deterministic log/output redaction."""
        rec = self.normalized()
        vals: list[str] = []
        for item in (
            rec.bank_name,
            rec.ach_routing_number,
            rec.wire_routing_number,
            rec.account_number,
            rec.swift_bic,
            rec.iban,
            rec.account_holder_name,
            rec.notes,
        ):
            if item and len(item.strip()) >= 4:
                vals.append(item.strip())
        vals.extend(rec.bank_address.sensitive_strings())
        return list(dict.fromkeys(vals))


@dataclass(frozen=True)
class PIIProfileRecord:
    """Owner or business entity PII stored encrypted in KeyringVault."""

    profile_id: str
    profile_type: str = "individual"
    full_legal_name: str | None = None
    business_name: str | None = None
    email: str | None = None
    phone: str | None = None
    physical_address: str | None = None
    mailing_address: str | None = None
    date_of_birth: str | None = None
    ssn_or_ein: str | None = None
    gov_id_type: str | None = None
    gov_id_number: str | None = None
    custom_fields: dict[str, str] = field(default_factory=dict)

    def normalized(self) -> PIIProfileRecord:
        clean_id = validate_profile_id(self.profile_id)
        ptype = (self.profile_type or "individual").strip().lower()
        if ptype not in ("individual", "business"):
            raise ValueError("profile_type must be 'individual' or 'business'")

        def _opt(val: str | None) -> str | None:
            if val is None:
                return None
            c = val.strip()
            return c or None

        clean_custom = {
            str(k).strip(): str(v).strip()
            for k, v in (self.custom_fields or {}).items()
            if str(k).strip() and str(v).strip()
        }
        return PIIProfileRecord(
            profile_id=clean_id,
            profile_type=ptype,
            full_legal_name=_opt(self.full_legal_name),
            business_name=_opt(self.business_name),
            email=_opt(self.email),
            phone=_opt(self.phone),
            physical_address=_opt(self.physical_address),
            mailing_address=_opt(self.mailing_address),
            date_of_birth=_opt(self.date_of_birth),
            ssn_or_ein=_opt(self.ssn_or_ein),
            gov_id_type=_opt(self.gov_id_type),
            gov_id_number=_opt(self.gov_id_number),
            custom_fields=clean_custom,
        )

    def to_dict(self) -> dict[str, Any]:
        rec = self.normalized()
        return {
            "profile_id": rec.profile_id,
            "profile_type": rec.profile_type,
            "full_legal_name": rec.full_legal_name,
            "business_name": rec.business_name,
            "email": rec.email,
            "phone": rec.phone,
            "physical_address": rec.physical_address,
            "mailing_address": rec.mailing_address,
            "date_of_birth": rec.date_of_birth,
            "ssn_or_ein": rec.ssn_or_ein,
            "gov_id_type": rec.gov_id_type,
            "gov_id_number": rec.gov_id_number,
            "custom_fields": dict(rec.custom_fields),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PIIProfileRecord:
        raw_custom = raw.get("custom_fields")
        custom = dict(raw_custom) if isinstance(raw_custom, dict) else {}
        return cls(
            profile_id=str(raw.get("profile_id") or ""),
            profile_type=str(raw.get("profile_type") or "individual"),
            full_legal_name=raw.get("full_legal_name"),
            business_name=raw.get("business_name"),
            email=raw.get("email"),
            phone=raw.get("phone"),
            physical_address=raw.get("physical_address"),
            mailing_address=raw.get("mailing_address"),
            date_of_birth=raw.get("date_of_birth"),
            ssn_or_ein=raw.get("ssn_or_ein"),
            gov_id_type=raw.get("gov_id_type"),
            gov_id_number=raw.get("gov_id_number"),
            custom_fields={str(k): str(v) for k, v in custom.items()},
        ).normalized()

    def to_masked_summary(self) -> dict[str, Any]:
        """Return strictly non-open-text metadata safe for status views & AI context."""
        rec = self.normalized()
        return {
            "profile_id": rec.profile_id,
            "profile_type": rec.profile_type,
            "has_full_legal_name": bool(rec.full_legal_name),
            "has_business_name": bool(rec.business_name),
            "has_email": bool(rec.email),
            "has_phone": bool(rec.phone),
            "phone_masked": mask_tail(rec.phone, visible=4),
            "has_physical_address": bool(rec.physical_address),
            "has_mailing_address": bool(rec.mailing_address),
            "has_date_of_birth": bool(rec.date_of_birth),
            "has_ssn_or_ein": bool(rec.ssn_or_ein),
            "ssn_or_ein_masked": mask_tail(rec.ssn_or_ein, visible=4),
            "has_gov_id": bool(rec.gov_id_number),
            "gov_id_type": rec.gov_id_type,
            "gov_id_masked": mask_tail(rec.gov_id_number, visible=4),
            "custom_field_keys": sorted(rec.custom_fields.keys()),
        }

    def sensitive_strings(self) -> list[str]:
        """Return all raw PII strings for deterministic log/output redaction."""
        rec = self.normalized()
        vals: list[str] = []
        for item in (
            rec.full_legal_name,
            rec.business_name,
            rec.email,
            rec.phone,
            rec.physical_address,
            rec.mailing_address,
            rec.date_of_birth,
            rec.ssn_or_ein,
            rec.gov_id_number,
            *rec.custom_fields.values(),
        ):
            if item and len(item.strip()) >= 4:
                vals.append(item.strip())
        return list(dict.fromkeys(vals))


class FinancialVault:
    """High-security wrapper around KeyringVault for Bank Accounts and PII.

    Invariants:
    - Raw bank/PII payloads are encrypted inside ``KeyringVault`` (default ``share_globally=False``).
    - Default governance policy is fail-closed: ``ai_access='deny'`` and ``require_human_approval=True``.
    - Masked summaries are cached in ``financial_index.json`` so status checks & AI agents
      never need to decrypt sensitive payloads and never receive open-text bank/PII data.
    """

    def __init__(
        self,
        vault: KeyringVault | None = None,
        *,
        policy_store: CredentialPolicyStore | None = None,
        index_path: Path | None = None,
    ) -> None:
        self.vault = vault or KeyringVault()
        self.policy_store = policy_store or CredentialPolicyStore(
            self.vault._resolved_os_dir / "credential_policies.json"
        )
        self.index_path = index_path or (self.vault._resolved_os_dir / "financial_index.json")

    @staticmethod
    def bank_vault_key(account_id: str) -> str:
        return validate_key_name(f"{BANK_KEY_PREFIX}{validate_profile_id(account_id)}")

    @staticmethod
    def pii_vault_key(profile_id: str) -> str:
        return validate_key_name(f"{PII_KEY_PREFIX}{validate_profile_id(profile_id)}")

    def _load_index(self) -> dict[str, dict[str, Any]]:
        if not self.index_path.is_file():
            return {"bank_accounts": {}, "pii_profiles": {}}
        try:
            raw = json.loads(self.index_path.read_text(encoding="utf-8"))
        except Exception:
            return {"bank_accounts": {}, "pii_profiles": {}}
        if not isinstance(raw, dict):
            return {"bank_accounts": {}, "pii_profiles": {}}
        return {
            "bank_accounts": dict(raw.get("bank_accounts") or {}),
            "pii_profiles": dict(raw.get("pii_profiles") or {}),
        }

    def _save_index(self, data: dict[str, dict[str, Any]]) -> None:
        self.index_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.index_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if os.name == "posix":
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        os.replace(tmp, self.index_path)

    def _ensure_deny_default_policy(self, vault_key: str) -> None:
        existing = self.policy_store.load_all()
        if vault_key not in existing:
            self.policy_store.upsert(
                vault_key,
                ai_access="deny",
                allowed_actions=("status", "check", "reveal_bank_details", "reveal_pii"),
                require_human_approval=True,
            )

    def set_bank_account(
        self,
        record: BankAccountRecord,
        *,
        share_globally: bool = False,
    ) -> dict[str, Any]:
        """Encrypt & store a bank account record; return strictly masked summary."""
        norm = record.normalized()
        vkey = self.bank_vault_key(norm.account_id)
        payload = json.dumps(norm.to_dict(), separators=(",", ":"), sort_keys=True)
        res = self.vault.set(vkey, payload, share_globally=share_globally)
        if not res.ok:
            raise RuntimeError(f"Failed to store encrypted bank account '{norm.account_id}': {res.error}")

        self._ensure_deny_default_policy(vkey)
        masked = norm.to_masked_summary()
        idx = self._load_index()
        idx["bank_accounts"][norm.account_id] = masked
        self._save_index(idx)
        return {"ok": True, "vault_key": vkey, "backends": list(res.backends), "summary": masked}

    def set_pii_profile(
        self,
        record: PIIProfileRecord,
        *,
        share_globally: bool = False,
    ) -> dict[str, Any]:
        """Encrypt & store a PII profile record; return strictly masked summary."""
        norm = record.normalized()
        vkey = self.pii_vault_key(norm.profile_id)
        payload = json.dumps(norm.to_dict(), separators=(",", ":"), sort_keys=True)
        res = self.vault.set(vkey, payload, share_globally=share_globally)
        if not res.ok:
            raise RuntimeError(f"Failed to store encrypted PII profile '{norm.profile_id}': {res.error}")

        self._ensure_deny_default_policy(vkey)
        masked = norm.to_masked_summary()
        idx = self._load_index()
        idx["pii_profiles"][norm.profile_id] = masked
        self._save_index(idx)
        return {"ok": True, "vault_key": vkey, "backends": list(res.backends), "summary": masked}

    def list_bank_accounts_masked(self) -> list[dict[str, Any]]:
        """List non-open-text masked summaries for all stored bank accounts."""
        idx = self._load_index()["bank_accounts"]
        out: list[dict[str, Any]] = []
        seen: set[str] = set()
        for acct_id, summary in sorted(idx.items()):
            seen.add(acct_id)
            out.append(dict(summary))
        for vkey in self.vault.list_keys():
            if vkey.startswith(BANK_KEY_PREFIX):
                acct_id = vkey[len(BANK_KEY_PREFIX) :]
                if acct_id not in seen:
                    out.append({"account_id": acct_id, "encrypted": True, "summary_cached": False})
        return out

    def list_pii_profiles_masked(self) -> list[dict[str, Any]]:
        """List non-open-text masked summaries for all stored PII profiles."""
        idx = self._load_index()["pii_profiles"]
        out: list[dict[str, Any]] = []
        seen: set[str] = set()
        for pid, summary in sorted(idx.items()):
            seen.add(pid)
            out.append(dict(summary))
        for vkey in self.vault.list_keys():
            if vkey.startswith(PII_KEY_PREFIX):
                pid = vkey[len(PII_KEY_PREFIX) :]
                if pid not in seen:
                    out.append({"profile_id": pid, "encrypted": True, "summary_cached": False})
        return out

    def get_bank_account_masked(self, account_id: str) -> dict[str, Any] | None:
        """Return masked summary for ``account_id`` without exposing open-text secrets."""
        clean_id = validate_profile_id(account_id)
        idx = self._load_index()["bank_accounts"]
        if clean_id in idx:
            return dict(idx[clean_id])
        vkey = self.bank_vault_key(clean_id)
        if self.vault.exists(vkey):
            return {"account_id": clean_id, "encrypted": True, "summary_cached": False}
        return None

    def get_pii_profile_masked(self, profile_id: str) -> dict[str, Any] | None:
        """Return masked summary for ``profile_id`` without exposing open-text PII."""
        clean_id = validate_profile_id(profile_id)
        idx = self._load_index()["pii_profiles"]
        if clean_id in idx:
            return dict(idx[clean_id])
        vkey = self.pii_vault_key(clean_id)
        if self.vault.exists(vkey):
            return {"profile_id": clean_id, "encrypted": True, "summary_cached": False}
        return None

    def reveal_bank_account(
        self,
        account_id: str,
        *,
        human_approved: bool = False,
        target_owner_id: str | None = None,
        bypass_ai_policy_for_human_cli: bool = False,
    ) -> BankAccountRecord:
        """Decrypt raw bank account details ONLY when explicitly authorized."""
        clean_id = validate_profile_id(account_id)
        vkey = self.bank_vault_key(clean_id)
        if not bypass_ai_policy_for_human_cli:
            pol = self.policy_store.get(vkey)
            decision = authorize_ai_credential_use(
                pol,
                target_owner_id=target_owner_id,
                action="reveal_bank_details",
                human_approved=human_approved,
            )
            if not decision.allowed:
                raise GovernanceViolationError(decision.reason)
        elif not human_approved:
            raise GovernanceViolationError("Human confirmation required to reveal bank account details.")

        raw = self.vault.get(vkey)
        if not raw:
            raise KeyError(f"Bank account '{clean_id}' not found in vault")
        return BankAccountRecord.from_dict(json.loads(raw))

    def reveal_pii_profile(
        self,
        profile_id: str,
        *,
        human_approved: bool = False,
        target_owner_id: str | None = None,
        bypass_ai_policy_for_human_cli: bool = False,
    ) -> PIIProfileRecord:
        """Decrypt raw PII profile ONLY when explicitly authorized."""
        clean_id = validate_profile_id(profile_id)
        vkey = self.pii_vault_key(clean_id)
        if not bypass_ai_policy_for_human_cli:
            pol = self.policy_store.get(vkey)
            decision = authorize_ai_credential_use(
                pol,
                target_owner_id=target_owner_id,
                action="reveal_pii",
                human_approved=human_approved,
            )
            if not decision.allowed:
                raise GovernanceViolationError(decision.reason)
        elif not human_approved:
            raise GovernanceViolationError("Human confirmation required to reveal PII profile.")

        raw = self.vault.get(vkey)
        if not raw:
            raise KeyError(f"PII profile '{clean_id}' not found in vault")
        return PIIProfileRecord.from_dict(json.loads(raw))

    def delete_bank_account(self, account_id: str) -> bool:
        clean_id = validate_profile_id(account_id)
        vkey = self.bank_vault_key(clean_id)
        removed = self.vault.delete(vkey)
        idx = self._load_index()
        if clean_id in idx["bank_accounts"]:
            del idx["bank_accounts"][clean_id]
            self._save_index(idx)
            removed = True
        self.policy_store.delete(vkey)
        return removed

    def delete_pii_profile(self, profile_id: str) -> bool:
        clean_id = validate_profile_id(profile_id)
        vkey = self.pii_vault_key(clean_id)
        removed = self.vault.delete(vkey)
        idx = self._load_index()
        if clean_id in idx["pii_profiles"]:
            del idx["pii_profiles"][clean_id]
            self._save_index(idx)
            removed = True
        self.policy_store.delete(vkey)
        return removed

    def collect_sensitive_values(self) -> list[str]:
        """Collect all stored bank/PII values in memory solely for log/output redaction."""
        values: list[str] = []
        for vkey in self.vault.list_keys():
            if vkey.startswith(BANK_KEY_PREFIX):
                raw = self.vault.get(vkey)
                if raw:
                    try:
                        values.extend(BankAccountRecord.from_dict(json.loads(raw)).sensitive_strings())
                    except Exception:
                        pass
            elif vkey.startswith(PII_KEY_PREFIX):
                raw = self.vault.get(vkey)
                if raw:
                    try:
                        values.extend(PIIProfileRecord.from_dict(json.loads(raw)).sensitive_strings())
                    except Exception:
                        pass
        return list(dict.fromkeys(values))
