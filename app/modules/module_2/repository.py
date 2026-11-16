from .base import VulnerabilityBase

class Repository:
    _vulnerabilities = {}

    @classmethod
    def add(cls, vulnerability: VulnerabilityBase) -> None:
        if vulnerability.vuln_id in cls._vulnerabilities:
            raise ValueError(f"Vulnerability with ID {vulnerability.vuln_id} already exists.")

        cls._vulnerabilities[vulnerability.vuln_id] = vulnerability


    @classmethod
    def remove(cls, vuln_id: str) -> None:
        if vuln_id not in cls._vulnerabilities:
            raise ValueError(f"Vulnerability with ID {vuln_id} does not exist.")
        
        cls._vulnerabilities.pop(vuln_id)


    @classmethod
    def find(cls, vuln_id: str) -> VulnerabilityBase:
        if vuln_id not in cls._vulnerabilities:
            raise ValueError(f"Vulnerability with ID {vuln_id} does not exist.")
        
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