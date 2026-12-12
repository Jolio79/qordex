"""Abstract base contract for all Qordex open-core and enterprise adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, ClassVar

from pydantic import BaseModel, Field

from qordex_adapters.sdk.models import (
    AdapterResult,
    Capability,
    IpoeEvent,
    compute_sha256,
)


class AdapterMetadata(BaseModel):
    name: str
    version: str
    vendor: str
    supported_os: tuple[str, ...] = ()
    capabilities: tuple[Capability, ...] = ("offline_config_parse",)


class ParseContext(BaseModel):
    actor_identity: str = "qordex-cli-local"
    policy_ref: str = "ROE-OFFLINE-DEFAULT"
    filename: str | None = None
    offline_only: bool = True
    extra: dict[str, Any] = Field(default_factory=dict)


class BaseAdapter(ABC):
    """Base interface implemented by every vendor or protocol adapter."""

    metadata: ClassVar[AdapterMetadata]

    @abstractmethod
    def can_handle(self, raw_content: str, filename: str | None = None) -> bool:
        """Return True when this adapter can parse the supplied offline artifact."""

    @abstractmethod
    def parse_offline(self, raw_content: str, context: ParseContext) -> AdapterResult:
        """Parse offline configuration/export text into canonical Qordex records."""

    def run_offline(self, raw_content: str, context: ParseContext | None = None) -> AdapterResult:
        """Execute offline parsing and always record the engine's own IPOE event.

        The engine writes its event whatever the adapter returns, so a plugin
        (including a third-party one) cannot replace or skip the evidence of
        what was parsed. Events the adapter adds are kept alongside it.
        """
        ctx = context or ParseContext()
        input_hash = compute_sha256(raw_content)
        result = self.parse_offline(raw_content, ctx)

        target = result.assets[0].external_id if result.assets else ctx.filename
        details: dict[str, Any] = {
            "adapter": self.metadata.name,
            "adapter_version": self.metadata.version,
            "filename": ctx.filename,
            "assets_count": len(result.assets),
            "crypto_findings_count": len(result.crypto_findings),
            "audit_findings_count": len(result.audit_findings),
            "adapter_events_count": len(result.ipoe_events),
        }
        if ctx.extra:
            details["context"] = ctx.extra
        result.ipoe_events.insert(
            0,
            IpoeEvent(
                actor_identity=ctx.actor_identity,
                policy_ref=ctx.policy_ref,
                action_type="offline_parse",
                target_ref=target,
                outcome="allowed",
                evidence_hash=input_hash,
                details=details,
            ),
        )
        return result
