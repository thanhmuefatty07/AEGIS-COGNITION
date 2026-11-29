"""Verification sessions, code reuse assessment, and deep verification run domain service."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any


class VerificationServiceModule:
    """Async-capable facade over VerificationFacade RPC handlers and code reuse checks."""

    def __init__(self, host: Any) -> None:
        self._host = host

    def inspect_project(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._verification_inspect_project(payload)

    def create_contract(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._verification_create_contract(payload)

    def start_session(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._verification_start_session(payload)

    def get_agent_packet(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._verification_get_agent_packet(payload)

    def observe_change(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._verification_observe_change(payload)

    def get_feedback(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._verification_get_feedback(payload)

    def propose_test_change(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._verification_propose_test_change(payload)

    def evaluate_test_change(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._verification_evaluate_test_change(payload)

    def apply_test_change(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._verification_apply_test_change(payload)

    def request_deep_run(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._verification_request_deep_run(payload)

    def inspect_run(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._verification_inspect_run(payload)

    def cancel_run(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._verification_cancel_run(payload)

    def resume_session(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._verification_resume_session(payload)

    def read_report(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._verification_read_report(payload)

    def assess_code_reuse(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._assess_code_reuse(payload)

    def materialize_code_reuse(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return self._host._materialize_code_reuse(payload)

    async def aread_report(self, payload: dict[str, Any]) -> Mapping[str, Any]:
        return await asyncio.to_thread(self.read_report, payload)


__all__ = ["VerificationServiceModule"]
