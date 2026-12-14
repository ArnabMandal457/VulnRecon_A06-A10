
from abc import ABC, abstractmethod

from core.models import ScanContext, ScanResult


class BaseModule(ABC):
    """
    Common interface for all VulnRecon scanning modules.

    Every scanning module must inherit from this class
    and implement the required methods.
    """

    module_id: str = ""
    name: str = ""

    @abstractmethod
    def scan(self, context: ScanContext) -> ScanResult:
        """
        Execute the module's security checks.

        Args:
            context: Shared information about the current scan.

        Returns:
            ScanResult containing findings and errors.
        """
        raise NotImplementedError
