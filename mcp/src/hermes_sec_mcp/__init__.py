"""hermes-sec-mcp: a skill repository served over the Model Context Protocol."""

from .server import VERSION, build

__all__ = ["build", "VERSION"]
__version__ = VERSION
