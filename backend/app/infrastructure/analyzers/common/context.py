from collections.abc import Callable
from functools import cached_property

from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.common.http import (
    InputValue,
    extract_inputs,
    path_of,
)


class TransactionContext:
    """Per-request cache shared by every family analyzer.

    Parsing (inputs, path) and feature sets used by several families are computed
    once per transaction instead of once per analyzer. Create a new context for
    each transaction; it is not thread-safe and must not outlive the request.
    """

    def __init__(self, transaction: HttpTransaction):
        self.transaction = transaction
        self._memo: dict[str, object] = {}

    @cached_property
    def inputs(self) -> list[InputValue]:
        return extract_inputs(self.transaction)

    @cached_property
    def path(self) -> str:
        return path_of(self.transaction)

    def memo[T](self, key: str, factory: Callable[[], T]) -> T:
        """Compute ``factory()`` once per context under ``key``."""
        if key not in self._memo:
            self._memo[key] = factory()
        return self._memo[key]  # type: ignore[return-value]
