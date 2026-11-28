from datetime import date
from .base import VulnerabilityBase
from .repository import Repository
# from ..module_1.implementations import AssetService

## ------------------------- Sub Classes -------------------------##

class SoftwareVulnerability(VulnerabilityBase):
    def __init__(self, *, software_name: str, software_version: str, vuln_id: str, asset_id: str,
            title: str, severity_score: float, due_date: date | str, status: str = "open") -> None:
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
        return (f"Upgrade {self.software_name} {self.software_version} "
                f"to the latest version released by the developer.")


    def default_fix_days(self) -> int:
        return 30


    def __str__(self) -> str:
        return f"{super().__str__()} | software: {self.software_name} {self.software_version}"


class ConfigurationVulnerability(VulnerabilityBase):
    def __init__(self, *, misconfiguration: str, vuln_id: str, asset_id: str, title: str,
            severity_score: float, due_date: date | str, status: str = "open") -> None:
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)
        self._misconfiguration = self._require_text(misconfiguration, "misconfiguration")


    @property
    def misconfiguration(self) -> str:
        return self._misconfiguration


    def fix_advice(self) -> str:
        return (f"Correct the '{self.misconfiguration}' setting "
                f"according to the secure configuration guidelines.")


    def default_fix_days(self) -> int:
        return 14


    def __str__(self) -> str:
        return f"{super().__str__()} | misconfiguration: {self.misconfiguration}"


class WeakPasswordVulnerability(VulnerabilityBase):
    _PRIVILEGED_ACCOUNTS = ("admin", "root", "administrator")

    def __init__(self, *, account_name: str, vuln_id: str, asset_id: str, title: str,
            severity_score: float, due_date: date | str, status: str = "open") -> None:
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)
        self._account_name = self._require_text(account_name, "account_name")


    @property
    def account_name(self) -> str:
        return self._account_name


    def is_privileged(self) -> bool:
        return self.account_name.lower() in self._PRIVILEGED_ACCOUNTS


    def fix_advice(self) -> str:
        return (f"Change the password of the '{self.account_name}' account "
                f"to a strong password of at least 12 characters.")


    def default_fix_days(self) -> int:
        return 1 if self.is_privileged() else 7


    def __str__(self) -> str:
        return f"{super().__str__()} | account: {self.account_name}"

## ------------------------- Service Classes ------------------------- ##

class VulnerabilityServices:
    @staticmethod
    def register_vulnerability(vulnerability: VulnerabilityBase) -> None:
        # Asset Control Here
        #
        #

        Repository.add(vulnerability)


    @staticmethod
    def remove_vulnerability(vuln_id: str) -> None:
        Repository.remove(vuln_id)


    @staticmethod
    def find_vulnerability(vuln_id: str) -> VulnerabilityBase | None:
        return Repository.find(vuln_id)


    @classmethod
    def change_title(cls, vuln_id: str, title: str) -> None:
        cls._get_vulnerability(vuln_id).title = title


    @classmethod
    def change_severity_score(cls, vuln_id: str, severity_score: float | int) -> None:
        cls._get_vulnerability(vuln_id).severity_score = severity_score


    @classmethod
    def change_status(cls, vuln_id: str, status: str) -> None:
        cls._get_vulnerability(vuln_id).status = status


    @staticmethod
    def determine_severity_level(score: float) -> str:
        VulnerabilityBase.validate_severity_score(score)
        return VulnerabilityBase.severity_level_from_score(score)


    @classmethod
    def list_by_asset(cls, asset_id: str, descending: bool = True,
            only_open: bool = False) -> list[VulnerabilityBase]:
        vulnerabilities = Repository.filter_by_asset(asset_id)

        if only_open:
            vulnerabilities = [v for v in vulnerabilities if cls._is_status_open(v.status)]

        return sorted(vulnerabilities, key=lambda v: v.severity_score, reverse=descending)


    @classmethod
    def list_expired_vulnerabilities(cls, descending: bool = False) -> list[VulnerabilityBase]:
        vulnerabilities = [v for v in Repository.get_all() if cls._is_status_open(v.status)]

        expired_vulnerabilities = [v for v in vulnerabilities if date.today() > v.due_date]

        return sorted(expired_vulnerabilities, key=lambda v: v.due_date, reverse=descending)


    @classmethod
    def calculate_average_severity_score_of(cls, asset_id: str) -> float:
        vulnerabilities = Repository.filter_by_asset(asset_id)

        list_of_scores = [s.severity_score for s in vulnerabilities
                          if cls._is_status_open(s.status)]

        return round(sum(list_of_scores) / len(list_of_scores), 1) if list_of_scores else 0.0


    @classmethod
    def prioritize(cls) -> list[tuple[str, float]]:
        priority_list_unordered = [(a, cls.calculate_average_severity_score_of(a))
                                   for a in Repository.get_all_asset_ids()]

        return sorted(priority_list_unordered, key=lambda score: score[1], reverse=True)


    @classmethod
    def summary_report(cls) -> dict:
        vulnerabilities = Repository.get_all()

        return {
            "total": len(vulnerabilities),
            "by_status": {s: len(Repository.filter_by_status(s))
                          for s in VulnerabilityBase.get_valid_statuses()},
            "by_level": {lvl: len(Repository.filter_by_severity_level(lvl))
                         for lvl in VulnerabilityBase.get_valid_severity_levels()},
            "expired": len(cls.list_expired_vulnerabilities()),
            "items": [f"{v}\n  Advice: {v.fix_advice()}" for v in vulnerabilities],
        }


    @staticmethod
    def _is_status_open(status: str) -> bool:
        return status in {"open", "in_fix"}


    @staticmethod
    def _get_vulnerability(vuln_id: str) -> VulnerabilityBase:
        vulnerability = Repository.find(vuln_id)

        if vulnerability is None:
            raise ValueError(f"Given id ({vuln_id}) doesn't match id inside of repository.")

        return vulnerability