"""Central OSINT Provider Registry — discovery, health checks, and auto-planning."""

from __future__ import annotations

from typing import Optional

from app.config import Settings
from app.osint.base import ProviderAdapter, ProviderHealth
from app.osint.providers.domain import (
    AmassCLIProvider,
    DNSXCLIProvider,
    DomainCTProvider,
    DomainDNSProvider,
    DomainRDAPProvider,
    SubfinderCLIProvider,
)
from app.osint.providers.email import (
    EmailDNSAuthProvider,
    HIBPEmailProvider,
    TheHarvesterCLIProvider,
)
from app.osint.providers.ip import (
    AbuseIPDBProvider,
    GreyNoiseIPProvider,
    IPInfoProvider,
    IPRDAPProvider,
    IPWhoisGeoProvider,
    VirusTotalIPDomainProvider,
)
from app.osint.providers.mock_provider import ControlledMockProvider
from app.osint.providers.phone import PhoneNumbersProvider
from app.osint.providers.username import (
    GitHubUsernameProvider,
    GitLabUsernameProvider,
    MaigretCLIProvider,
    SherlockCLIProvider,
)
from app.osint.providers.web import (
    GoogleCSEProvider,
    URLScanProvider,
    WaybackMachineProvider,
    WebPageMetadataProvider,
)
from app.osint.tool_runner import ControlledToolRunner


class ProviderRegistry:
    def __init__(self) -> None:
        self._providers: dict[str, ProviderAdapter] = {}

    def register(self, provider: ProviderAdapter) -> None:
        self._providers[provider.name] = provider

    def get(self, name: str) -> Optional[ProviderAdapter]:
        return self._providers.get(name)

    def all(self) -> list[ProviderAdapter]:
        return list(self._providers.values())

    def list_health(
        self, settings: Settings, tool_runner: Optional[ControlledToolRunner] = None
    ) -> list[ProviderHealth]:
        return [p.health(settings, tool_runner=tool_runner) for p in self._providers.values()]

    def select_providers(
        self,
        identifier_type: str,
        *,
        settings: Settings,
        requested: Optional[list[str]] = None,
        use_mock: bool = False,
        tool_runner: Optional[ControlledToolRunner] = None,
    ) -> list[ProviderAdapter]:
        if use_mock:
            mock = self._providers.get("mock_offline_test")
            return [mock] if mock else []

        if requested:
            selected: list[ProviderAdapter] = []
            for name in requested:
                p = self._providers.get(name)
                if not p:
                    raise ValueError(f"Unknown OSINT provider: '{name}'.")
                if p.source_type == "mock":
                    raise ValueError("Mock provider requires explicit use_mock=true flag.")
                if identifier_type not in p.supported_types:
                    raise ValueError(
                        f"Provider '{name}' does not support identifier type '{identifier_type}'."
                    )
                selected.append(p)
            return selected

        # Automatic selection: all enabled_by_default providers supporting identifier_type
        return [
            p
            for p in self._providers.values()
            if p.enabled_by_default and identifier_type in p.supported_types
        ]


def build_default_registry() -> ProviderRegistry:
    reg = ProviderRegistry()
    for cls in (
        # Domain
        DomainRDAPProvider,
        DomainDNSProvider,
        DomainCTProvider,
        SubfinderCLIProvider,
        DNSXCLIProvider,
        AmassCLIProvider,
        # Username
        GitHubUsernameProvider,
        GitLabUsernameProvider,
        MaigretCLIProvider,
        SherlockCLIProvider,
        # Email
        EmailDNSAuthProvider,
        HIBPEmailProvider,
        TheHarvesterCLIProvider,
        # IP & ASN
        IPRDAPProvider,
        IPWhoisGeoProvider,
        IPInfoProvider,
        AbuseIPDBProvider,
        VirusTotalIPDomainProvider,
        GreyNoiseIPProvider,
        # Web
        WaybackMachineProvider,
        URLScanProvider,
        WebPageMetadataProvider,
        GoogleCSEProvider,
        # Phone
        PhoneNumbersProvider,
        # Controlled offline mock
        ControlledMockProvider,
    ):
        reg.register(cls())
    return reg
