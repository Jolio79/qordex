"""Plugin registry with explicit registration and entry_points auto-discovery."""

from __future__ import annotations

from importlib.metadata import entry_points

from qordex_adapters.sdk.base import AdapterMetadata, BaseAdapter, ParseContext
from qordex_adapters.sdk.models import AdapterResult

ENTRYPOINT_GROUP = "qordex.adapters"


class AdapterRegistrationError(ValueError):
    """Raised when an adapter fails validation or collides with an existing name."""


class AdapterNotFoundError(LookupError):
    """Raised when no registered adapter matches a name or artifact."""


class AdapterRegistry:
    """Manages open-core and external (qordex-ent) adapter plugins."""

    def __init__(self) -> None:
        self._adapters: dict[str, type[BaseAdapter]] = {}

    def register(self, adapter_cls: type[BaseAdapter], *, replace: bool = False) -> None:
        if not isinstance(adapter_cls, type) or not issubclass(adapter_cls, BaseAdapter):
            raise AdapterRegistrationError(f"{adapter_cls!r} must subclass BaseAdapter")
        name = adapter_cls.metadata.name
        if name in self._adapters and not replace:
            raise AdapterRegistrationError(f"Adapter '{name}' is already registered")
        self._adapters[name] = adapter_cls

    def discover_entrypoints(self, group: str = ENTRYPOINT_GROUP) -> int:
        """Load installed plugins declared under [project.entry-points.'qordex.adapters']."""
        loaded = 0
        for ep in entry_points(group=group):
            candidate = ep.load()
            self.register(candidate, replace=True)
            loaded += 1
        return loaded

    def get(self, name: str) -> BaseAdapter:
        if name not in self._adapters:
            raise AdapterNotFoundError(f"Adapter '{name}' is not registered")
        return self._adapters[name]()

    def list_adapters(self) -> list[AdapterMetadata]:
        return [cls.metadata for cls in self._adapters.values()]

    def detect(self, raw_content: str, filename: str | None = None) -> BaseAdapter | None:
        for cls in self._adapters.values():
            instance = cls()
            if instance.can_handle(raw_content, filename=filename):
                return instance
        return None

    def parse_auto(
        self,
        raw_content: str,
        context: ParseContext | None = None,
    ) -> AdapterResult:
        ctx = context or ParseContext()
        adapter = self.detect(raw_content, filename=ctx.filename)
        if adapter is None:
            raise AdapterNotFoundError(
                f"No registered adapter could handle artifact (filename={ctx.filename!r})"
            )
        return adapter.run_offline(raw_content, ctx)