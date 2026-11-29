from .base import VulnerabilityBase


class Repository:
    _vulnerabilities: dict[str, VulnerabilityBase] = {}
    _vulnerability_ids_by_asset_id: dict[str, list[str]] = {}

    @classmethod
    def add(cls, vulnerability: VulnerabilityBase) -> None:
        cls.validate_for_add(vulnerability)
        cls._vulnerabilities[vulnerability.vuln_id] = vulnerability
        cls._vulnerability_ids_by_asset_id.setdefault(vulnerability.asset_id, []).append(
            vulnerability.vuln_id)


    @classmethod
    def remove(cls, vuln_id: str) -> None:
        cls.validate_for_remove(vuln_id)
        vulnerability = cls._vulnerabilities.pop(vuln_id)

        ids = cls._vulnerability_ids_by_asset_id[vulnerability.asset_id]
        ids.remove(vuln_id)

        if not ids:
            cls._vulnerability_ids_by_asset_id.pop(vulnerability.asset_id)


    @classmethod
    def clear(cls) -> None:
        cls._vulnerabilities.clear()
        cls._vulnerability_ids_by_asset_id.clear()


    @classmethod
    def find(cls, vuln_id: str) -> VulnerabilityBase | None:
        return cls._vulnerabilities.get(vuln_id)


    @classmethod
    def filter_by_asset(cls, asset_id: str) -> list[VulnerabilityBase]:
        return [cls._vulnerabilities[i]
                for i in cls._vulnerability_ids_by_asset_id.get(asset_id, [])]


    @classmethod
    def filter_by_status(cls, status: str) -> list[VulnerabilityBase]:
        return [v for v in cls.get_all() if v.status == status]


    @classmethod
    def filter_by_severity_level(cls, level: str) -> list[VulnerabilityBase]:
        return [v for v in cls.get_all() if v.severity_level == level]


    @classmethod
    def count_by_type(cls, vulnerability_type: type[VulnerabilityBase]) -> int:
        return sum(1 for v in cls.get_all() if isinstance(v, vulnerability_type))


    @classmethod
    def get_ids(cls) -> list[str]:
        return list(cls._vulnerabilities.keys())


    @classmethod
    def get_all(cls) -> list[VulnerabilityBase]:
        return list(cls._vulnerabilities.values())


    @classmethod
    def get_all_asset_ids(cls) -> list[str]:
        return list(cls._vulnerability_ids_by_asset_id.keys())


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
    def is_exists(cls, vuln_id: str) -> bool:
        return vuln_id in cls._vulnerabilities
