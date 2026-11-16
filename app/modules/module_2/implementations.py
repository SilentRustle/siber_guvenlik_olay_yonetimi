# app/modules/module_2/implementations.py
from app.modules.module_2.base import BaseClass2

class Base2SubClass1(BaseClass2):
    def method2(self):
        print(f"Sinif Attribute: {self.base2Attribute}")

class Base2SubClass2(BaseClass2):
    def method2(self):
        print(f"Sinif Attribute: {self.base2Attribute}")

## ------------------------- Sub Classes -------------------------##
from .base import VulnerabilityBase

class SoftwareVulnerability(VulnerabilityBase):
    def __init__(self, software_name: str, vuln_id: str, asset_id: str, title: str, severity_score: float, due_date: str, status: str) -> None:
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)
        self.software_name = software_name


class ConfigurationVulnerability(VulnerabilityBase):
    def __init__(self, vuln_id: str, asset_id: str, title: str, severity_score: float, due_date: str, status: str) -> None:
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)


class WeakPasswordVulnerability(VulnerabilityBase):
    def __init__(self, vuln_id: str, asset_id: str, title: str, severity_score: float, due_date: str, status: str) -> None:
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)

## ------------------------- Service Classes -------------------------##

class VulnerabilityService:
    pass

