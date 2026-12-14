
import pytest

from core.base_module import BaseModule
from core.engine import ScanEngine
from core.models import (
    ScanContext,
    ScanResult,
    ScanTarget,
)
from core.registry import ModuleRegistry


class SuccessfulModule(BaseModule):
    module_id = "A06"
    name = "Successful Test Module"

    def scan(self, context: ScanContext) -> ScanResult:
        return ScanResult(module_id=self.module_id)


class FailingModule(BaseModule):
    module_id = "A07"
    name = "Failing Test Module"

    def scan(self, context: ScanContext) -> ScanResult:
        raise RuntimeError("Simulated module failure")


class AnotherModule(BaseModule):
    module_id = "A08"
    name = "Another Test Module"

    def scan(self, context: ScanContext) -> ScanResult:
        return ScanResult(module_id=self.module_id)


class InvalidResultModule(BaseModule):
    module_id = "A09"
    name = "Invalid Result Module"

    def scan(self, context: ScanContext):
        return "Invalid result"


class WrongIDModule(BaseModule):
    module_id = "A10"
    name = "Wrong ID Module"

    def scan(self, context: ScanContext) -> ScanResult:
        return ScanResult(module_id="WRONG")


@pytest.fixture
def context():
    return ScanContext(
        target=ScanTarget("https://example.com"),
        scan_id="engine-test-001",
    )


@pytest.fixture
def registry():
    registry = ModuleRegistry()

    registry.register(SuccessfulModule())
    registry.register(FailingModule())
    registry.register(AnotherModule())
    registry.register(InvalidResultModule())
    registry.register(WrongIDModule())

    return registry


@pytest.fixture
def engine(registry):
    return ScanEngine(registry)


def test_run_single_module(engine, context):
    result = engine.run_module("A06", context)

    assert isinstance(result, ScanResult)
    assert result.module_id == "A06"
    assert result.completed is True
    assert result.errors == []


def test_failing_module_is_handled(engine, context):
    result = engine.run_module("A07", context)

    assert result.completed is False
    assert result.module_id == "A07"
    assert len(result.errors) == 1
    assert "Simulated module failure" in result.errors[0]


def test_unknown_module_is_handled(engine, context):
    result = engine.run_module("A99", context)

    assert result.completed is False
    assert result.module_id == "A99"
    assert len(result.errors) == 1


def test_run_all_modules(engine, context):
    results = engine.run_all(context)

    assert len(results) == 5
    assert [r.module_id for r in results] == [
        "A06", "A07", "A08", "A09", "A10"
    ]


def test_failure_does_not_stop_other_modules(
    engine, context
):
    results = engine.run_all(context)

    assert results[0].completed is True
    assert results[1].completed is False
    assert results[2].completed is True


def test_run_selected_modules(engine, context):
    results = engine.run_selected(
        context,
        ["A06", "A08"],
    )

    assert len(results) == 2
    assert results[0].module_id == "A06"
    assert results[1].module_id == "A08"


def test_invalid_result_type_is_rejected(
    engine, context
):
    result = engine.run_module("A09", context)

    assert result.completed is False
    assert "TypeError" in result.errors[0]


def test_wrong_module_id_is_rejected(
    engine, context
):
    result = engine.run_module("A10", context)

    assert result.completed is False
    assert "ValueError" in result.errors[0]


def test_empty_registry(context):
    engine = ScanEngine(ModuleRegistry())

    assert engine.run_all(context) == []


def test_empty_module_selection(engine, context):
    assert engine.run_selected(context, []) == []


def test_duplicate_selection_is_removed(
    engine, context
):
    results = engine.run_selected(
        context,
        ["A06", "A06", "A08"],
    )

    assert len(results) == 2
    assert [r.module_id for r in results] == [
        "A06", "A08"
    ]
