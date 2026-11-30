"""Bounded verification adapters.

Adapters describe commands and parse receipts.  They do not own process
execution; the existing Lab execution-cell/tool-call path remains the only
authority allowed to run them.
"""

from .cpp import CppAdapter
from .dotnet import DotnetAdapter
from .generic import (
    AdapterCapabilities,
    AdapterFailure,
    BoundedCommand,
    GenericBoundedAdapter,
    ParsedTestResult,
)
from .go import GoAdapter
from .jvm import JvmAdapter
from .node import JavaScriptNodeAdapter, NodeAdapter
from .python import PythonAdapter
from .registry import AdapterDescriptor, AdapterRegistry
from .ruby_php import PhpAdapter, RubyAdapter
from .rust import RustAdapter
from .swift_dart import DartAdapter, SwiftAdapter

__all__ = [
    "AdapterCapabilities",
    "AdapterDescriptor",
    "AdapterFailure",
    "AdapterRegistry",
    "BoundedCommand",
    "CppAdapter",
    "DartAdapter",
    "DotnetAdapter",
    "GenericBoundedAdapter",
    "GoAdapter",
    "JavaScriptNodeAdapter",
    "JvmAdapter",
    "NodeAdapter",
    "ParsedTestResult",
    "PhpAdapter",
    "PythonAdapter",
    "RubyAdapter",
    "RustAdapter",
    "SwiftAdapter",
]
