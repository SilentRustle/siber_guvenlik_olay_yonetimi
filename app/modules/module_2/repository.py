from .base import VulnerabilityBase

class Repository:
    _vulnerabilities = {}

    @classmethod
    def add(cls, vulnerability: VulnerabilityBase) -> None:
        cls.validate_for_add(vulnerability)
        cls._vulnerabilities[vulnerability.vuln_id] = vulnerability


    @classmethod
    def remove(cls, vuln_id: str) -> None:
        cls.validate_for_remove(vuln_id)
        cls._vulnerabilities.pop(vuln_id)


    @classmethod
    def find(cls, vuln_id: str) -> VulnerabilityBase | None:
        if not cls.is_exists(vuln_id):
            return None

        return cls._vulnerabilities[vuln_id]


    @classmethod
    def filter_by_asset(cls, asset_id: str) -> VulnerabilityBase | None:
        for v in cls._vulnerabilities.values():
            if v.asset_id == asset_id:
                return v

        return None


    @classmethod
    def filter_by_status(cls, status: str) -> VulnerabilityBase | None:
        for v in cls._vulnerabilities.values():
            if v.status == status:
                return v

        return None


    @classmethod
    def validate_for_add(cls, vulnerability: VulnerabilityBase) -> None:
        if not isinstance(vulnerability, VulnerabilityBase):
            raise ValueError(f"Vulnerability must be an instance of VulnerabilityBase. Given type: {type(vulnerability).__name__}")

        if Repository.is_exists(vulnerability.vuln_id):
            raise ValueError(f"Vulnerability with ID {vulnerability.vuln_id} already exists.")


    @classmethod
    def validate_for_remove(cls, vuln_id: str) -> None:
        if not cls.is_exists(vuln_id):
            raise ValueError(f"Vulnerability with ID {vuln_id} does not exist.")


    @classmethod
    def can_be_added(cls, vulnerability: VulnerabilityBase) -> bool:
        try:
            cls.validate_for_add(vulnerability)
            return True

        except:
            return False

    @classmethod
    def can_be_removed(cls, vulnerability: VulnerabilityBase) -> bool:
        try:
            cls.validate_for_remove(vulnerability)
            return True

        except:
            return False


    @classmethod
    def is_exists(cls, vuln_id: str) -> bool:
        return vuln_id in cls._vulnerabilities
