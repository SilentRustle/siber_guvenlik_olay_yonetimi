from .base import VulnerabilityBase

class Repository:
    _vulnerabilities = {}
    _vulnerability_ids_by_asset_id = {}

    @classmethod
    def add(cls, vulnerability: VulnerabilityBase) -> None:
        cls.validate_for_add(vulnerability)
        cls._vulnerabilities[vulnerability.vuln_id] = vulnerability
        cls._vulnerabilities_by_asset[vulnerability.asset_id] = vulnerability.vuln_id


    @classmethod
    def remove(cls, vuln_id: str) -> None:
        cls.validate_for_remove(vuln_id)
        cls._vulnerabilities.pop(vuln_id)

    @classmethod
    def find(cls, vuln_id: str) -> VulnerabilityBase | None:
        return cls._vulnerabilities.get(vuln_id)


    @classmethod
    def filter_by_asset(cls, asset_id: str) -> VulnerabilityBase | None:
        for v in cls.get_all():
            if v.asset_id == asset_id:
                return v

        return None


    @classmethod
    def filter_by_status(cls, status: str) -> list[VulnerabilityBase]:
        list_of_vulnerabilities = []

        for v in cls.get_all():
            if v.status == status:
                list_of_vulnerabilities.append(v)

        return list_of_vulnerabilities


    @classmethod
    def get_all(cls) -> list[VulnerabilityBase]:
        return list(cls._vulnerabilities.values())


    @classmethod
    def validate_for_add(cls, vulnerability: VulnerabilityBase) -> None:
        if not isinstance(vulnerability, VulnerabilityBase):
            raise TypeError(
                f"Vulnerability must be an instance of VulnerabilityBase. "
                f"Given type: {type(vulnerability).__name__}"
            )

        if cls.is_exists(vulnerability.vuln_id):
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

        except (ValueError, TypeError):
            return False

    @classmethod
    def can_be_removed(cls, vuln_id: str) -> bool:
        try:
            cls.validate_for_remove(vuln_id)
            return True

        except ValueError:
            return False


    @classmethod
    def is_exists(cls, vuln_id: str) -> bool:
        return vuln_id in cls._vulnerabilities
