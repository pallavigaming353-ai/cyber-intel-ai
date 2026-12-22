"""Phone Intelligence Provider using Python `phonenumbers` (Apache-2.0).

Strictly offline numbering-plan analysis: NEVER accesses telecom subscriber KYC,
call detail records (CDRs), live GPS location, or private carrier databases.
"""

from __future__ import annotations

import time

from app.osint.base import (
    ErrorClass,
    ExecutionStatus,
    NormalizedObservation,
    ProviderAdapter,
    ProviderCategory,
    ProviderContext,
    ProviderResult,
)

_NUMBER_TYPE_LABELS = {
    0: "fixed_line",
    1: "mobile",
    2: "fixed_line_or_mobile",
    3: "toll_free",
    4: "premium_rate",
    5: "shared_cost",
    6: "voip",
    7: "personal_number",
    8: "pager",
    9: "uan",
    10: "voicemail",
    99: "unknown",
}


class PhoneNumbersProvider(ProviderAdapter):
    name = "phone_libphonenumber"
    display_name = "Phone Numbering Analysis (phonenumbers)"
    category = ProviderCategory.PHONE
    supported_types = ("phone",)
    source_type = "local_library"
    license = "Apache-2.0 (google/libphonenumber port)"
    official_docs = "https://github.com/daviddrysdale/python-phonenumbers"
    limitations = (
        "Offline numbering-plan metadata only. Original carrier may differ after Mobile Number "
        "Portability (MNP). NEVER provides subscriber KYC, CDRs, or live location."
    )

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        started = time.monotonic()
        try:
            import phonenumbers
            from phonenumbers import carrier, geocoder, timezone as pn_tz
        except ImportError as exc:
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NOT_CONFIGURED,
                source_type=self.source_type,
                error_class=ErrorClass.TOOL_UNAVAILABLE,
                error_message=f"Python package 'phonenumbers' not installed: {exc}",
            )

        try:
            parsed = phonenumbers.parse(target, None)
        except phonenumbers.NumberParseException as exc:
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.ERROR,
                source_type=self.source_type,
                error_class=ErrorClass.INVALID_INPUT,
                error_message=str(exc),
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        intl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        is_possible = phonenumbers.is_possible_number(parsed)
        is_valid = phonenumbers.is_valid_number(parsed)
        region_code = phonenumbers.region_code_for_number(parsed)
        num_type_code = phonenumbers.number_type(parsed)
        num_type_label = _NUMBER_TYPE_LABELS.get(int(num_type_code), "unknown")
        orig_carrier = carrier.name_for_number(parsed, "en") or None
        geo_desc = geocoder.description_for_number(parsed, "en") or None
        tz_list = list(pn_tz.time_zones_for_number(parsed) or [])

        duration_ms = int((time.monotonic() - started) * 1000)
        return ProviderResult(
            provider_name=self.name,
            category=self.category.value,
            status=ExecutionStatus.OK,
            source_type=self.source_type,
            duration_ms=duration_ms,
            observations=[
                NormalizedObservation(
                    provider_name=self.name,
                    category=self.category.value,
                    source_name=self.display_name,
                    source_url="https://www.itu.int/rec/T-REC-E.164",
                    observation_type="phone_numbering_plan",
                    entity_type="phone",
                    entity_value=e164,
                    source_type=self.source_type,
                    summary=(
                        f"{intl} — valid={is_valid}, region={region_code or '?'}, "
                        f"type={num_type_label}, original_carrier={orig_carrier or 'unknown'} "
                        "(NO subscriber identity inferred)."
                    ),
                    raw_payload={
                        "input": target,
                        "country_code": parsed.country_code,
                        "national_number": str(parsed.national_number),
                        "is_possible": is_possible,
                        "is_valid": is_valid,
                        "region_code": region_code,
                        "number_type": num_type_label,
                        "original_carrier_hint": orig_carrier,
                        "geo_description": geo_desc,
                        "timezones": tz_list,
                    },
                    normalized={
                        "e164": e164,
                        "international": intl,
                        "country_code": parsed.country_code,
                        "region_code": region_code,
                        "is_possible": is_possible,
                        "is_valid": is_valid,
                        "number_type": num_type_label,
                        "original_carrier_hint": orig_carrier,
                        "geo_description": geo_desc,
                        "timezones": tz_list,
                        "subscriber_kyc_available": False,
                    },
                    confidence="high" if is_valid else "low",
                    confidence_rationale="Deterministic offline ITU-T E.164 / libphonenumber numbering rules.",
                    limitations=self.limitations,
                )
            ],
        )
