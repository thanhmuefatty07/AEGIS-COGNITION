"""Integer nanodollar cache-aware CostBudgetController with fail-closed reserve-before-hunt."""

from __future__ import annotations

from dataclasses import dataclass, field

NANODOLLARS_PER_DOLLAR = 1_000_000_000


class BudgetExceededError(RuntimeError):
    """Raised when a verification or security hunt operation would exceed budget."""


@dataclass(frozen=True)
class CostSchedule:
    input_per_1m_tokens_nd: int
    cached_input_per_1m_tokens_nd: int
    output_per_1m_tokens_nd: int
    sandbox_cpu_second_nd: int = 0


@dataclass(frozen=True)
class UsageTelemetry:
    input_tokens: int = 0
    cached_input_tokens: int = 0
    output_tokens: int = 0
    sandbox_cpu_seconds: int = 0

    def compute_cost_nd(self, schedule: CostSchedule) -> int:
        if any(
            val < 0
            for val in (self.input_tokens, self.cached_input_tokens, self.output_tokens, self.sandbox_cpu_seconds)
        ):
            raise ValueError("usage counts cannot be negative")
        billable_input = max(0, self.input_tokens - self.cached_input_tokens)
        in_cost = (billable_input * schedule.input_per_1m_tokens_nd + 999_999) // 1_000_000
        cached_cost = (self.cached_input_tokens * schedule.cached_input_per_1m_tokens_nd + 999_999) // 1_000_000
        out_cost = (self.output_tokens * schedule.output_per_1m_tokens_nd + 999_999) // 1_000_000
        sandbox_cost = self.sandbox_cpu_seconds * schedule.sandbox_cpu_second_nd
        return in_cost + cached_cost + out_cost + sandbox_cost


@dataclass(frozen=True)
class BudgetReservation:
    reservation_id: str
    operation_id: str
    reserved_nd: int


@dataclass
class CostBudgetController:
    """Fail-closed integer nanodollar cost controller preventing verification budget overrun."""

    cap_nd: int
    spent_nd: int = 0
    reserved_nd: int = 0
    active_reservations: dict[str, int] = field(default_factory=lambda: dict[str, int]())

    def __post_init__(self) -> None:
        if type(self.cap_nd) is not int or self.cap_nd <= 0:
            raise ValueError("cap_nd must be a positive integer")

    @property
    def remaining_nd(self) -> int:
        return max(0, self.cap_nd - self.spent_nd - self.reserved_nd)

    def reserve_before_hunt(self, operation_id: str, estimated_nd: int) -> BudgetReservation:
        if not operation_id.strip() or type(estimated_nd) is not int or estimated_nd <= 0:
            raise ValueError("operation_id and positive integer estimated_nd required")
        if operation_id in self.active_reservations:
            raise ValueError(f"duplicate active reservation for operation `{operation_id}`")
        if self.spent_nd + self.reserved_nd + estimated_nd > self.cap_nd:
            raise BudgetExceededError(
                f"budget cap exceeded: spent={self.spent_nd} reserved={self.reserved_nd} requested={estimated_nd} cap={self.cap_nd}"
            )
        self.reserved_nd += estimated_nd
        self.active_reservations[operation_id] = estimated_nd
        return BudgetReservation(
            reservation_id=f"res-{operation_id}",
            operation_id=operation_id,
            reserved_nd=estimated_nd,
        )

    def settle(self, reservation: BudgetReservation, *, usage: UsageTelemetry, schedule: CostSchedule) -> int:
        if reservation.operation_id not in self.active_reservations:
            raise ValueError(f"unknown or already settled reservation `{reservation.operation_id}`")
        actual_nd = usage.compute_cost_nd(schedule)
        held = self.active_reservations.pop(reservation.operation_id)
        self.reserved_nd -= held
        self.spent_nd += actual_nd
        if self.spent_nd + self.reserved_nd > self.cap_nd:
            raise BudgetExceededError(
                f"settlement exceeded budget cap: spent={self.spent_nd} reserved={self.reserved_nd} actual={actual_nd} cap={self.cap_nd}"
            )
        return actual_nd


__all__ = [
    "NANODOLLARS_PER_DOLLAR",
    "BudgetExceededError",
    "BudgetReservation",
    "CostBudgetController",
    "CostSchedule",
    "UsageTelemetry",
]
