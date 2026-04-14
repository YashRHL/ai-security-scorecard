"""Registry mapping connector names to their classes."""

from __future__ import annotations

from typing import TYPE_CHECKING

import httpx

if TYPE_CHECKING:
    from scorecard.connectors.base import BaseConnector

# Lazy imports to avoid circular dependencies
_CONNECTOR_MAP: dict[str, str] = {
    "github": "scorecard.connectors.github:GitHubConnector",
    "github_code": "scorecard.connectors.github_code:GitHubCodeConnector",
    "deps_dev": "scorecard.connectors.deps_dev:DepsDevConnector",
    "osv": "scorecard.connectors.osv:OSVConnector",
    "cisa_kev": "scorecard.connectors.cisa_kev:CISAKEVConnector",
    "npm": "scorecard.connectors.npm:NpmConnector",
    "pypi": "scorecard.connectors.pypi:PyPIConnector",
    "mcp_registry": "scorecard.connectors.mcp_registry:MCPRegistryConnector",
    "huggingface": "scorecard.connectors.huggingface:HuggingFaceConnector",
    "openrouter": "scorecard.connectors.openrouter:OpenRouterConnector",
    "http_scanner": "scorecard.connectors.http_scanner:HttpScannerConnector",
    "web_crawler": "scorecard.connectors.web_crawler:WebCrawlerConnector",
    "llm_parser": "scorecard.connectors.llm_parser:LLMParserConnector",
    "huggingface_spaces": "scorecard.connectors.huggingface_spaces:HuggingFaceSpacesConnector",
}

_CLASS_CACHE: dict[str, type] = {}


def _import_class(dotted: str) -> type:
    if dotted in _CLASS_CACHE:
        return _CLASS_CACHE[dotted]
    module_path, class_name = dotted.rsplit(":", 1)
    import importlib
    mod = importlib.import_module(module_path)
    cls = getattr(mod, class_name)
    _CLASS_CACHE[dotted] = cls
    return cls


def create_connector(name: str, client: httpx.AsyncClient) -> BaseConnector:
    """Instantiate a connector by name."""
    if name not in _CONNECTOR_MAP:
        raise ValueError(f"Unknown connector: {name!r}. Available: {sorted(_CONNECTOR_MAP)}")
    cls = _import_class(_CONNECTOR_MAP[name])
    return cls(client)


def list_connectors() -> list[str]:
    return sorted(_CONNECTOR_MAP.keys())
