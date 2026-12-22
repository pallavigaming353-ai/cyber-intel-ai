"""Username Intelligence Providers: GitHub Public API, GitLab Public API,
and allowlisted CLI adapters for Maigret & Sherlock.
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import quote

from app.config import Settings
from app.osint.base import (
    ErrorClass,
    ExecutionStatus,
    NormalizedObservation,
    ProviderAdapter,
    ProviderCategory,
    ProviderContext,
    ProviderHealth,
    ProviderResult,
)
from app.osint.providers.domain import _map_http_outcome
from app.security_net import safe_get_json

USERNAME_DISCLAIMER = (
    "A matching public username does NOT confirm human identity or common ownership. "
    "Independent corroboration is strictly required."
)


class GitHubUsernameProvider(ProviderAdapter):
    name = "username_github"
    display_name = "GitHub Public Users API"
    category = ProviderCategory.USERNAME
    supported_types = ("username",)
    source_type = "live"
    license = "GitHub REST API Public Terms"
    official_docs = "https://docs.github.com/en/rest/users/users"
    limitations = f"Unauthenticated quota ~60 req/hr/IP. {USERNAME_DISCLAIMER}"

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        started = time.monotonic()
        api_url = f"https://api.github.com/users/{quote(target, safe='')}"
        outcome, payload, err = safe_get_json(
            ctx.http_client,
            api_url,
            headers={"Accept": "application/vnd.github+json"},
            timeout=ctx.settings.osint_http_timeout_seconds,
            dns_resolver=ctx.dns_resolver,
        )
        duration_ms = int((time.monotonic() - started) * 1000)

        if outcome == "not_found":
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NO_DATA,
                duration_ms=duration_ms,
                observations=[
                    NormalizedObservation(
                        provider_name=self.name,
                        category=self.category.value,
                        source_name=self.display_name,
                        source_url=f"https://github.com/{quote(target, safe='')}",
                        observation_type="account_lookup",
                        entity_type="username",
                        entity_value=target,
                        data_status="not_found",
                        summary=f"No public GitHub account found for username '{target}'.",
                        confidence="medium",
                        confidence_rationale="GitHub Public Users API returned HTTP 404.",
                        limitations=self.limitations,
                    )
                ],
            )
        if outcome != "ok" or not payload:
            st, ec = _map_http_outcome(outcome)
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=st,
                error_class=ec,
                error_message=err,
                duration_ms=duration_ms,
            )

        data = payload.get("json") or {}
        if not isinstance(data, dict):
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.ERROR,
                error_class=ErrorClass.INVALID_RESPONSE,
                error_message="Unexpected GitHub response format",
                duration_ms=duration_ms,
            )

        profile_url = str(data.get("html_url") or f"https://github.com/{target}")
        observations: list[NormalizedObservation] = [
            NormalizedObservation(
                provider_name=self.name,
                category=self.category.value,
                source_name=self.display_name,
                source_url=profile_url,
                observation_type="public_profile",
                entity_type="social_url",
                entity_value=profile_url,
                summary=(
                    f"Public GitHub profile '{data.get('login')}' exists "
                    f"(repos: {data.get('public_repos')}, followers: {data.get('followers')})."
                ),
                raw_payload={
                    k: data.get(k)
                    for k in (
                        "login", "id", "html_url", "type", "name", "company", "blog",
                        "location", "bio", "public_repos", "followers", "following", "created_at",
                    )
                },
                normalized={
                    "platform": "GitHub",
                    "username": data.get("login"),
                    "profile_url": profile_url,
                    "display_name": data.get("name"),
                    "account_type": data.get("type"),
                    "public_repos": data.get("public_repos"),
                    "followers": data.get("followers"),
                    "blog": data.get("blog") or None,
                    "created_at": data.get("created_at"),
                    "parent_username": target,
                    "relation": "possible_profile_match",
                },
                confidence="low",
                confidence_rationale="Exact username string match only; identity is NOT confirmed.",
                limitations=self.limitations,
                event_time=data.get("created_at"),
            )
        ]

        return ProviderResult(
            provider_name=self.name,
            category=self.category.value,
            status=ExecutionStatus.OK,
            duration_ms=duration_ms,
            observations=observations,
        )


class GitLabUsernameProvider(ProviderAdapter):
    name = "username_gitlab"
    display_name = "GitLab Public Users API"
    category = ProviderCategory.USERNAME
    supported_types = ("username",)
    source_type = "live"
    license = "GitLab REST API Public Terms"
    official_docs = "https://docs.gitlab.com/ee/api/users.html"
    limitations = f"Rate-limited on public gitlab.com. {USERNAME_DISCLAIMER}"

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        started = time.monotonic()
        api_url = f"https://gitlab.com/api/v4/users?username={quote(target, safe='')}"
        outcome, payload, err = safe_get_json(
            ctx.http_client,
            api_url,
            timeout=ctx.settings.osint_http_timeout_seconds,
            dns_resolver=ctx.dns_resolver,
        )
        duration_ms = int((time.monotonic() - started) * 1000)

        if outcome != "ok" or not payload:
            st, ec = _map_http_outcome(outcome)
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=st,
                error_class=ec,
                error_message=err,
                duration_ms=duration_ms,
            )

        users = payload.get("json")
        if not isinstance(users, list):
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.ERROR,
                error_class=ErrorClass.INVALID_RESPONSE,
                error_message="Unexpected GitLab response format",
                duration_ms=duration_ms,
            )

        if not users:
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NO_DATA,
                duration_ms=duration_ms,
                observations=[
                    NormalizedObservation(
                        provider_name=self.name,
                        category=self.category.value,
                        source_name=self.display_name,
                        source_url=f"https://gitlab.com/{quote(target, safe='')}",
                        observation_type="account_lookup",
                        entity_type="username",
                        entity_value=target,
                        data_status="not_found",
                        summary=f"No public GitLab account found for username '{target}'.",
                        confidence="medium",
                        confidence_rationale="GitLab Public Users API returned empty list.",
                        limitations=self.limitations,
                    )
                ],
            )

        user = users[0] if isinstance(users[0], dict) else {}
        profile_url = str(user.get("web_url") or f"https://gitlab.com/{target}")
        return ProviderResult(
            provider_name=self.name,
            category=self.category.value,
            status=ExecutionStatus.OK,
            duration_ms=duration_ms,
            observations=[
                NormalizedObservation(
                    provider_name=self.name,
                    category=self.category.value,
                    source_name=self.display_name,
                    source_url=profile_url,
                    observation_type="public_profile",
                    entity_type="social_url",
                    entity_value=profile_url,
                    summary=f"Public GitLab profile '{user.get('username')}' exists (state: {user.get('state')}).",
                    raw_payload={
                        k: user.get(k) for k in ("id", "username", "name", "state", "web_url", "avatar_url")
                    },
                    normalized={
                        "platform": "GitLab",
                        "username": user.get("username"),
                        "profile_url": profile_url,
                        "display_name": user.get("name"),
                        "state": user.get("state"),
                        "parent_username": target,
                        "relation": "possible_profile_match",
                    },
                    confidence="low",
                    confidence_rationale="Exact username string match only; identity is NOT confirmed.",
                    limitations=self.limitations,
                )
            ],
        )


class _BaseUsernameCLIProvider(ProviderAdapter):
    tool_id: str = ""
    category = ProviderCategory.USERNAME
    supported_types = ("username",)
    source_type = "cli_tool"
    enabled_by_default = False

    def health(self, settings: Settings, tool_runner: Any = None) -> ProviderHealth:
        installed = bool(tool_runner and tool_runner.resolve_binary(self.tool_id))
        version = tool_runner.detect_version(self.tool_id) if installed else ""
        return ProviderHealth(
            provider_name=self.name,
            category=self.category.value,
            display_name=self.display_name,
            supported_types=list(self.supported_types),
            source_type=self.source_type,
            configured=installed,
            available=installed,
            requires_api_key=[],
            license=self.license,
            status="ready" if installed else "tool_missing",
            detail=(
                f"Allowlisted CLI installed ({version})"
                if installed
                else f"Optional CLI tool '{self.tool_id}' is not installed on host."
            ),
            version=version or "",
            limitations=f"{self.limitations} {USERNAME_DISCLAIMER}",
            official_docs=self.official_docs,
        )

    def _build_args(self, target: str) -> list[str]:
        raise NotImplementedError

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        if not ctx.tool_runner or not ctx.tool_runner.resolve_binary(self.tool_id):
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NOT_CONFIGURED,
                source_type=self.source_type,
                error_class=ErrorClass.TOOL_UNAVAILABLE,
                error_message=f"CLI tool '{self.tool_id}' is not installed on host.",
            )
        res = ctx.tool_runner.run(
            self.tool_id,
            self._build_args(target),
            timeout=ctx.settings.osint_tool_timeout_seconds,
            cancel_event=ctx.cancel_event,
        )
        if not res.ok:
            st = (
                ExecutionStatus.CANCELLED
                if res.cancelled
                else ExecutionStatus.TIMEOUT
                if res.timed_out
                else ExecutionStatus.ERROR
            )
            ec = (
                ErrorClass.CANCELLED
                if res.cancelled
                else ErrorClass.TIMEOUT
                if res.timed_out
                else ErrorClass.UPSTREAM_ERROR
            )
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=st,
                source_type=self.source_type,
                error_class=ec,
                error_message=res.error,
                duration_ms=res.duration_ms,
            )
        lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip() and "http" in ln]
        if not lines:
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NO_DATA,
                source_type=self.source_type,
                duration_ms=res.duration_ms,
            )
        return ProviderResult(
            provider_name=self.name,
            category=self.category.value,
            status=ExecutionStatus.OK,
            source_type=self.source_type,
            duration_ms=res.duration_ms,
            observations=[
                NormalizedObservation(
                    provider_name=self.name,
                    category=self.category.value,
                    source_name=self.display_name,
                    source_url=self.official_docs,
                    observation_type="username_enumeration",
                    entity_type="username",
                    entity_value=target,
                    source_type=self.source_type,
                    summary=f"{self.display_name} returned {len(lines)} potential public URL match(es).",
                    raw_payload={"matches": lines[:100]},
                    normalized={"username": target, "matches": lines[:100]},
                    confidence="low",
                    confidence_rationale="Automated username presence check; prone to false positives.",
                    limitations=f"{self.limitations} {USERNAME_DISCLAIMER}",
                )
            ],
        )


class MaigretCLIProvider(_BaseUsernameCLIProvider):
    name = "username_maigret"
    display_name = "Maigret (CLI)"
    tool_id = "maigret"
    license = "MIT"
    official_docs = "https://github.com/soxoj/maigret"
    limitations = "Requires Maigret CLI installed separately; respect site rate limits & ToS."

    def _build_args(self, target: str) -> list[str]:
        return [target, "--no-color", "--timeout", "10"]


class SherlockCLIProvider(_BaseUsernameCLIProvider):
    name = "username_sherlock"
    display_name = "Sherlock (CLI)"
    tool_id = "sherlock"
    license = "MIT"
    official_docs = "https://github.com/sherlock-project/sherlock"
    limitations = "Requires Sherlock CLI installed separately; false positives occur frequently."

    def _build_args(self, target: str) -> list[str]:
        return [target, "--print-found", "--timeout", "10", "--no-color"]
