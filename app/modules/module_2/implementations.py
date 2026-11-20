# app/modules/module_2/implementations.py
## ------------------------- Sub Classes -------------------------##
from .base import VulnerabilityBase
from .repository import Repository

class SoftwareVulnerability(VulnerabilityBase):
    def __init__(self, vuln_id: str, asset_id: str, title: str, severity_score: float, due_date: str, status: str, software_name: str) -> None:
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)
        self.software_name = software_name
        

class ConfigurationVulnerability(VulnerabilityBase):
    def __init__(self, vuln_id: str, asset_id: str, title: str, severity_score: float, due_date: str, status: str) -> None:
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)


class WeakPasswordVulnerability(VulnerabilityBase):
    def __init__(self, vuln_id: str, asset_id: str, title: str, severity_score: float, due_date: str, status: str) -> None:
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)

## ------------------------- Service Classes ------------------------- ##

class VulnerabilityServices:
    def register_vulnerability(self, vulnerability: VulnerabilityBase) -> None:        
        if not Repository.can_be_added(vulnerability):
            return
    pass

