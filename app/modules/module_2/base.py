from abc import ABC, abstractmethod

class BaseClass2(ABC):
    def __init__(self, parameter: str):
        self.base2Attribute = parameter

    @abstractmethod
    def method2(self) -> None:
        # model tanimii
        pass

## ------------------------- ##

class VulnerabilityBase(ABC):
    def __init__(self, vuln_id: str, asset_id: str, title: str, severity_score: float, due_date: str, status: str) -> None:
        self.vuln_id = vuln_id
        self.asset_id = asset_id
        self.title = title
        self.severity_score = severity_score
        self.due_date = due_date
        self.status = status
