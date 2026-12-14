
import pytest

from core.base_module import BaseModule
from core.models import ScanContext, ScanResult, ScanTarget


class ExampleModule(BaseModule):
    module_id = "TEST"
    name = "Example Test Module"

    def scan(self, context: ScanContext) -> ScanResult:
        return ScanResult(module_id=self.module_id)


def test_valid_module_can_be_created():
    module = ExampleModule()

    assert module.module_id == "TEST"
    assert module.name == "Example Test Module"


def test_module_scan_returns_scan_result():
    module = ExampleModule()

    context = ScanContext(
        target=ScanTarget("https://example.com"),
        scan_id="test-001",
    )

    result = module.scan(context)

    assert isinstance(result, ScanResult)
    assert result.module_id == "TEST"


def test_base_module_cannot_be_instantiated():
    with pytest.raises(TypeError):
        BaseModule()


def test_module_without_scan_method_cannot_be_created():
    class IncompleteModule(BaseModule):
        module_id = "INCOMPLETE"
        name = "Incomplete Module"

    with pytest.raises(TypeError):
        IncompleteModule()
