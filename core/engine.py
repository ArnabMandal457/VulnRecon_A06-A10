
from core.models import ScanContext, ScanResult
from core.registry import ModuleRegistry


class ScanEngine:
    """
    Coordinates the execution of registered scanning modules.
    """

    def __init__(self, registry: ModuleRegistry):
        self.registry = registry

    def run_module(
        self,
        module_id: str,
        context: ScanContext,
    ) -> ScanResult:
        """
        Execute a single registered scanning module.
        """
        try:
            module = self.registry.get(module_id)

            result = module.scan(context)

            if not isinstance(result, ScanResult):
                raise TypeError(
                    "Module must return a ScanResult object."
                )

            if result.module_id != module_id:
                raise ValueError(
                    "Returned module ID does not match "
                    "the requested module ID."
                )

            return result

        except Exception as error:
            return ScanResult(
                module_id=module_id,
                errors=[
                    f"{type(error).__name__}: {error}"
                ],
                completed=False,
            )

    def run_all(
        self,
        context: ScanContext,
    ) -> list[ScanResult]:
        """
        Execute all registered scanning modules.
        """
        return self.run_selected(
            context,
            self.registry.get_all_ids(),
        )

    def run_selected(
        self,
        context: ScanContext,
        module_ids: list[str],
    ) -> list[ScanResult]:
        """
        Execute only the selected scanning modules.
        """
        results: list[ScanResult] = []

        # Remove duplicate IDs while preserving order.
        unique_ids = list(dict.fromkeys(module_ids))

        for module_id in unique_ids:
            result = self.run_module(
                module_id,
                context,
            )

            results.append(result)

        return results
