from abc import ABC, abstractmethod
from datetime import datetime, date

class VulnerabilityBase(ABC):
    MIN_SEVERITY_SCORE = 0.0
    MAX_SEVERITY_SCORE = 10.0

    _SEVERITY_LEVELS = (
        "none",
        "low",
        "medium",
        "high",
        "critical",
    )

    _STATUS_TRANSITIONS = {
        "open": {"in_fix", "accepted"},
        "in_fix": {"fixed", "open"},
        "fixed": {"open"},
        "accepted": set(),
    }

    def __init__(self, vuln_id: str, asset_id: str, title: str, severity_score: float, due_date: date | str, status: str = "open") -> None:
        self._vuln_id = self._require_text(vuln_id, "vuln_id")
        self._asset_id = self._require_text(asset_id, "asset_id")

        self.title = title
        self.severity_score = severity_score
        self.due_date = due_date

        self.validate_status(status)
        self._status = status


    @property
    def vuln_id(self) -> str:
        return self._vuln_id


    @property
    def asset_id(self) -> str:
        return self._asset_id


    @property
    def title(self) -> str:
        return self._title


    @title.setter
    def title(self, value: str) -> None:
        self._title = self._require_text(value, "title")


    @property
    def severity_score(self) -> float:
        return self._severity_score


    @severity_score.setter
    def severity_score(self, value: float) -> None:
        self.validate_severity_score(value)
        self._severity_score = float(value)
        self._severity_level = self.severity_level_from_score(self._severity_score)


    @property
    def severity_level(self) -> str:
        return self._severity_level


    @property
    def due_date(self) -> date:
        return self._due_date


    @due_date.setter
    def due_date(self, value: date | str) -> None:
        if isinstance(value, datetime):
            self._due_date = value.date()

        elif isinstance(value, date):
            self._due_date = value

        elif isinstance(value, str):
            try:
                self._due_date = date.strptime(value.strip(), "%Y-%m-%d")
            except ValueError:
                raise ValueError(f"due_date must be in 'YYYY-MM-DD' format. Given: {value}")

        else:
            raise TypeError(f"due_date must be a date object or a string in 'YYYY-MM-DD' format. Given type: {type(value).__name__}")


    @property
    def status(self) -> str:
        return self._status


    @status.setter
    def status(self, value: str) -> None:
        self.validate_status(value)

        if not self.can_transition_to(value):
            raise ValueError(
                f"Invalid status transition from {self.status} to {value}. "
                f"Valid transitions are: {self._STATUS_TRANSITIONS[self.status]}"
            )

        self._status = value


    def can_transition_to(self, new_status: str) -> bool:
        return new_status in self._STATUS_TRANSITIONS[self.status]


    @staticmethod
    def validate_severity_score(score: float | int) -> None:
        if isinstance(score, bool) or not isinstance(score, (float, int)):
            raise TypeError("Severity score must be a float or int.")

        if not (VulnerabilityBase.MIN_SEVERITY_SCORE <= score <= VulnerabilityBase.MAX_SEVERITY_SCORE):
            raise ValueError(f"Severity score must be between {VulnerabilityBase.MIN_SEVERITY_SCORE} and {VulnerabilityBase.MAX_SEVERITY_SCORE}. Given: {score}")


    @staticmethod
    def validate_status(status: str) -> None:
        if not isinstance(status, str):
            raise TypeError(f"Status must be a string. Given type: {type(status).__name__}")

        valid_statuses = VulnerabilityBase.get_valid_statuses()

        if status not in valid_statuses:
            raise ValueError(f"Invalid status: {status}. Valid statuses are: {valid_statuses}")


    @staticmethod
    def get_valid_statuses() -> tuple[str, ...]:
        return tuple(VulnerabilityBase._STATUS_TRANSITIONS.keys())


    @staticmethod
    def get_valid_severity_levels() -> tuple[str, ...]:
        return VulnerabilityBase._SEVERITY_LEVELS


    @staticmethod
    def severity_level_from_score(score: float | int) -> str:
        if score == 0:
            return "none"

        if score < 4.0:
            return "low"

        if score < 7.0:
            return "medium"

        if score < 9.0:
            return "high"

        return "critical"


    @staticmethod
    def _require_text(value: str, field_name: str) -> str:
        if not isinstance(value, str):
            raise TypeError(f"{field_name} must be a string. Given type: {type(value).__name__}")

        clean_value = value.strip()

        if not clean_value:
            raise ValueError(f"{field_name} cannot be empty or whitespace.")

        return clean_value

    @abstractmethod
    def fix_advice(self) -> str:
        pass

    @abstractmethod
    def default_fix_days(self) -> int:
        pass

    @abstractmethod
    def details(self) -> str:
        return (f"[{self.vuln_id}] {self.title} | asset: {self.asset_id} | "
                f"score: {self.severity_score} ({self.severity_level}) | "
                f"status: {self.status} | due date: {self.due_date}")