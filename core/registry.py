
from core.base_module import BaseModule


class ModuleRegistry:
    """
    Stores and manages registered scanning modules.
    """

    def __init__(self):
        self._modules: dict[str, BaseModule] = {}

    def register(self, module: BaseModule) -> None:
        """
        Register a scanning module.
        """
        if not isinstance(module, BaseModule):
            raise TypeError("Module must inherit from BaseModule.")

        if not module.module_id:
            raise ValueError("Module ID cannot be empty.")

        if module.module_id in self._modules:
            raise ValueError(
                f"Module '{module.module_id}' is already registered."
            )

        self._modules[module.module_id] = module

    def get(self, module_id: str) -> BaseModule:
        """
        Retrieve a module using its ID.
        """
        if module_id not in self._modules:
            raise KeyError(f"Module '{module_id}' is not registered.")

        return self._modules[module_id]

    def get_all(self) -> list[BaseModule]:
        """
        Return all registered modules.
        """
        return list(self._modules.values())

    def get_all_ids(self) -> list[str]:
        """
        Return all registered module IDs.
        """
        return list(self._modules.keys())

    def unregister(self, module_id: str) -> None:
        """
        Remove a registered module.
        """
        if module_id not in self._modules:
            raise KeyError(f"Module '{module_id}' is not registered.")

        del self._modules[module_id]
