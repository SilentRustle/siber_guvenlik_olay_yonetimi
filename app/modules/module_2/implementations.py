## ------------------------- Sub Classes -------------------------##
from .base import VulnerabilityBase
from .repository import Repository
from datetime import date

class SoftwareVulnerability(VulnerabilityBase):
    def __init__(self, *, software_name: str, software_version: str, vuln_id: str, asset_id: str, title: str, severity_score: float, due_date: date | str, status: str = "open") -> None:
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)
        self._software_name = self._require_text(software_name, "software_name")
        self.software_version = software_version


    @property
    def software_name(self) -> str:
        return self._software_name


    @property
    def software_version(self) -> str:
        return self._software_version

    @software_version.setter
    def software_version(self, value: str) -> None:
        self._software_version = self._require_text(value, "software_version")


    def fix_advice(self) -> str:
        return f"Upgrade {self.software_name} {self.software_version} to the latest version released by the developer."


    def default_fix_days(self) -> int:
        return 30


    def details(self) -> str:
        return f"{super().details()} | software: {self.software_name} {self.software_version}"
        

class ConfigurationVulnerability(VulnerabilityBase):
    def __init__(self, *, misconfiguration: str, vuln_id: str, asset_id: str, title: str, severity_score: float, due_date: date | str, status: str = "open") -> None:
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)
        self._misconfiguration = self._require_text(misconfiguration, "misconfiguration")


    @property
    def misconfiguration(self) -> str:
        return self._misconfiguration


    def fix_advice(self) -> str:
        return f"Correct the '{self.misconfiguration}' setting according to the secure configuration guidelines."


    def default_fix_days(self) -> int:
        return 14


    def details(self) -> str:
        return f"{super().details()} | misconfiguration: {self.misconfiguration}"


class WeakPasswordVulnerability(VulnerabilityBase):
    PRIVILEGED_ACCOUNTS = ("admin", "root", "administrator")

    def __init__(self, *, account_name: str, vuln_id: str, asset_id: str, title: str, severity_score: float, due_date: date | str, status: str = "open") -> None:
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)
        self._account_name = self._require_text(account_name, "account_name")


    @property
    def account_name(self) -> str:
        return self._account_name


    def is_privileged(self) -> bool:
        return self.account_name.lower() in self.PRIVILEGED_ACCOUNTS


    def fix_advice(self) -> str:
        return f"Change the password of the '{self.account_name}' account to a strong password of at least 12 characters."


    def default_fix_days(self) -> int:
        return 1 if self.is_privileged() else 7


    def details(self) -> str:
        return f"{super().details()} | account: {self.account_name}"

## ------------------------- Service Classes ------------------------- ##

class VulnerabilityServices:
    def register_vulnerability(self, vulnerability: VulnerabilityBase) -> None:        
        Repository.add(vulnerability)

