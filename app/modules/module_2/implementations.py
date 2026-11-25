## ------------------------- Sub Classes -------------------------##
from .base import VulnerabilityBase
from .repository import Repository
from datetime import datetime, date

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
    @staticmethod
    def register_vulnerability(vulnerability: VulnerabilityBase) -> None:
        # Asset Control Here
        #
        #

        Repository.add(vulnerability)


    @staticmethod
    def change_status(vuln_id: str, status: str) -> None:
        vulnerability = Repository.find(vuln_id)

        if vulnerability is None:
            raise ValueError(f"Given id ({vuln_id}) doesn't match id inside of repository.")

        vulnerability.status = status


    @staticmethod
    def determine_severity_level(score: float) -> str:
        VulnerabilityBase.validate_severity_score(score)
        return VulnerabilityBase.severity_level_from_score(score)


    @staticmethod
    def list_by_asset(asset_id: str, descending: bool = True, only_open: bool = False) -> list[VulnerabilityBase]:
        vulnerabilities = Repository.filter_by_asset(asset_id)

        if only_open:
            vulnerabilities = [v for v in vulnerabilities if v.status in ("open", "in_fix")]

        return sorted(vulnerabilities, key=lambda v: v.severity_score, reverse=descending)


    @staticmethod
    def list_expired_vulnerabilities(descending: bool = True) -> list[VulnerabilityBase]:
        vulnerabilities = [v for v in Repository.get_all() if v.status not in ["fixed", "accepted"]]

        expired_vulnerabilities = [v for v in vulnerabilities if date.today() > v.due_date]

        return sorted(expired_vulnerabilities, key=lambda v: v.due_date, reverse=descending)


    @staticmethod
    def summary_report() -> dict:
        vulnerabilities = Repository.get_all()

        return {
            "total": len(vulnerabilities),
            "by_status": {s: len(Repository.filter_by_status(s)) for s in VulnerabilityBase.get_valid_statuses()},
            "by_level": {lvl: len(Repository.filter_by_severity_level(lvl))
                         for lvl in VulnerabilityBase.get_valid_severity_levels()},
            "expired": len(VulnerabilityServices.list_expired_vulnerabilities()),
            "items": [f"{v.details()}\n  Advice: {v.fix_advice()}" for v in vulnerabilities],
        }