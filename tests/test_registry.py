
import pytest

from core.base_module import BaseModule
from core.models import ScanContext, ScanResult
from core.registry import ModuleRegistry


class ExampleModule(BaseModule):
    module_id = "A06"
    name = "Insecure Design"

    def scan(self, context: ScanContext) -> ScanResult:
        return ScanResult(module_id=self.module_id)


class AnotherModule(BaseModule):
    module_id = "A07"
    name = "Authentication Failures"

    def scan(self, context: ScanContext) -> ScanResult:
        return ScanResult(module_id=self.module_id)


def test_register_module():
    registry = ModuleRegistry()
    module = ExampleModule()

    registry.register(module)

    assert registry.get("A06") is module


def test_duplicate_module_registration_is_rejected():
    registry = ModuleRegistry()

    registry.register(ExampleModule())

    with pytest.raises(ValueError):
        registry.register(ExampleModule())


def test_invalid_module_type_is_rejected():
    registry = ModuleRegistry()

    with pytest.raises(TypeError):
        registry.register("not a module")


def test_empty_module_id_is_rejected():
    class EmptyIDModule(ExampleModule):
        module_id = ""

    registry = ModuleRegistry()

    with pytest.raises(ValueError):
        registry.register(EmptyIDModule())


def test_get_unknown_module():
    registry = ModuleRegistry()

    with pytest.raises(KeyError):
        registry.get("A99")


def test_get_all_modules():
    registry = ModuleRegistry()

    first = ExampleModule()
    second = AnotherModule()

    registry.register(first)
    registry.register(second)

    assert registry.get_all() == [first, second]


def test_get_all_ids():
    registry = ModuleRegistry()

    registry.register(ExampleModule())
    registry.register(AnotherModule())

    assert registry.get_all_ids() == ["A06", "A07"]


def test_unregister_module():
    registry = ModuleRegistry()

    registry.register(ExampleModule())
    registry.unregister("A06")

    assert registry.get_all_ids() == []


def test_unregister_unknown_module():
    registry = ModuleRegistry()

    with pytest.raises(KeyError):
        registry.unregister("A99")
