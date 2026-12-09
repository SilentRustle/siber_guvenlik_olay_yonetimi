from abc import ABC, abstractmethod
from datetime import date, datetime


# Olay müdahale aksiyonları için doğrulama, durum geçişi ve soyut arayüzleri tanımlayan temel sınıf.
class ResponseActionBase(ABC):
    VALID_STATUSES: tuple[str, ...] = ("assigned", "in_progress", "completed", "failed")
    ALLOWED_TRANSITIONS: dict[str, tuple[str, ...]] = {
        "assigned": ("in_progress", "failed"),
        "in_progress": ("completed", "failed"),
        "completed": (),
        "failed": ("assigned",),
    }

    # Aksiyon kimliği, olay kimliği, sorumlu, son tarih ve başlangıç durumunu kurar.
    def __init__(self, action_id: str, incident_id: str, assignee: str, due_date: str,
            status: str = "assigned", priority_level: int = 2, notes: list[str] | None = None,
            ) -> None:
        
        self.action_id = action_id
        self.incident_id = incident_id
        self.assignee = assignee
        self.due_date = due_date
        self._status = "assigned"
        self.status = status
        self.priority_level = priority_level
        self._created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._completed_at: str | None = None
        self._notes: list[str] = list(notes) if notes else []

    # Aksiyon kimliğini döndürür.
    @property
    def action_id(self) -> str:
        return self._action_id

    # Aksiyon kimliğini 'ACT-' formatına göre doğrular ve atar.
    @action_id.setter
    def action_id(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("action_id boş olmayan bir metin olmalıdır.")
        if not self.validate_identifier(value.strip(), "ACT"):
            raise ValueError("action_id 'ACT-' ön eki ile başlamalıdır.")
        self._action_id = value.strip()

    # İlişkili olay kimliğini döndürür.
    @property
    def incident_id(self) -> str:
        return self._incident_id

    # Olay kimliğini 'INC-' formatına göre doğrular ve atar.
    @incident_id.setter
    def incident_id(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("incident_id boş olmayan bir metin olmalıdır.")
        if not self.validate_identifier(value.strip(), "INC"):
            raise ValueError("incident_id 'INC-' ön eki ile başlamalıdır.")
        self._incident_id = value.strip()

    # Aksiyon sorumlusunu döndürür.
    @property
    def assignee(self) -> str:
        return self._assignee

    # Sorumlu adını en az 3 karakter olacak şekilde doğrular ve atar.
    @assignee.setter
    def assignee(self, value: str) -> None:
        if not isinstance(value, str) or len(value.strip()) < 3:
            raise ValueError("assignee en az 3 karakterli geçerli bir isim olmalıdır.")
        self._assignee = value.strip()

    # Hedef bitiş tarihini döndürür.
    @property
    def due_date(self) -> str:
        return self._due_date

    # Bitiş tarihinin 'YYYY-MM-DD' formatında olduğunu doğrular ve atar.
    @due_date.setter
    def due_date(self, value: str) -> None:
        if not isinstance(value, str) or not self.validate_date_format(value.strip()):
            raise ValueError("due_date 'YYYY-MM-DD' formatında geçerli bir tarih olmalıdır.")
        self._due_date = value.strip()

    # Mevcut aksiyon durumunu döndürür.
    @property
    def status(self) -> str:
        return self._status

    # İzin verilen durum geçiş kurallarına göre aksiyon durumunu günceller.
    @status.setter
    def status(self, new_status: str) -> None:
        if not isinstance(new_status, str) or new_status not in self.VALID_STATUSES:
            raise ValueError(f"Geçersiz durum değeri: {new_status}")
        if new_status == self._status:
            return
        allowed = self.ALLOWED_TRANSITIONS.get(self._status, ())
        if new_status not in allowed:
            raise ValueError(
                f"'{self._status}' durumundan '{new_status}' durumuna geçiş yapılamaz."
            )
        self._status = new_status
        if new_status == "completed":
            self._completed_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        elif new_status == "assigned":
            self._completed_at = None

    # Öncelik seviyesini döndürür.
    @property
    def priority_level(self) -> int:
        return self._priority_level

    # Öncelik seviyesinin 1 ile 5 arasında bir tam sayı olduğunu doğrular ve atar.
    @priority_level.setter
    def priority_level(self, value: int) -> None:
        if not isinstance(value, int) or isinstance(value, bool) or not (1 <= value <= 5):
            raise ValueError("priority_level 1 ile 5 arasında bir tam sayı olmalıdır.")
        self._priority_level = value

    # Kayıt oluşturulma zaman damgasını döndürür.
    @property
    def created_at(self) -> str:
        return self._created_at

    # Tamamlanma zaman damgasını döndürür.
    @property
    def completed_at(self) -> str | None:
        return self._completed_at

    # Aksiyon notlarının kopyasını döndürür.
    @property
    def notes(self) -> list[str]:
        return list(self._notes)

    # Zaman damgalı yeni bir notu aksiyon geçmişine ekler.
    def add_note(self, note: str) -> None:
        if not isinstance(note, str) or not note.strip():
            raise ValueError("Eklenecek not boş olamaz.")
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")
        self._notes.append(f"[{timestamp}] {note.strip()}")

    # Referans tarihe göre aksiyonun gecikmiş olup olmadığını kontrol eder.
    def is_overdue(self, reference_date: str | None = None) -> bool:
        if self._status in ("completed", "failed"):
            return False
        ref_str = reference_date if reference_date else date.today().strftime("%Y-%m-%d")
        if not self.validate_date_format(ref_str):
            raise ValueError("Referans tarih 'YYYY-MM-DD' formatında olmalıdır.")
        due_obj = datetime.strptime(self._due_date, "%Y-%m-%d").date()
        ref_obj = datetime.strptime(ref_str, "%Y-%m-%d").date()
        return ref_obj > due_obj

    # Hedef tarihe kalan gün sayısını (negatifse geçen gün sayısını) hesaplar.
    def days_remaining(self, reference_date: str | None = None) -> int:
        ref_str = reference_date if reference_date else date.today().strftime("%Y-%m-%d")
        if not self.validate_date_format(ref_str):
            raise ValueError("Referans tarih 'YYYY-MM-DD' formatında olmalıdır.")
        due_obj = datetime.strptime(self._due_date, "%Y-%m-%d").date()
        ref_obj = datetime.strptime(ref_str, "%Y-%m-%d").date()
        return (due_obj - ref_obj).days

    # Aksiyon verilerini sözlük yapısına dönüştürür.
    def to_dict(self) -> dict[str, object]:
        return {
            "action_type": self.__class__.__name__,
            "action_id": self._action_id,
            "incident_id": self._incident_id,
            "assignee": self._assignee,
            "due_date": self._due_date,
            "status": self._status,
            "priority_level": self._priority_level,
            "created_at": self._created_at,
            "completed_at": self._completed_at,
            "notes": list(self._notes),
            "estimated_effort": self.calculate_effort_score(),
        }

    # Desteklenen tüm durum adlarının listesini döndürür.
    @classmethod
    def get_supported_statuses(cls) -> list[str]:
        return list(cls.VALID_STATUSES)

    # Verilen mevcut durumdan geçilebilecek sonraki durumları döndürür.
    @classmethod
    def get_allowed_next_statuses(cls, current_status: str) -> list[str]:
        if current_status not in cls.ALLOWED_TRANSITIONS:
            raise ValueError(f"Bilinmeyen durum: {current_status}")
        return list(cls.ALLOWED_TRANSITIONS[current_status])

    # Metnin geçerli bir 'YYYY-MM-DD' tarihi olup olmadığını doğrular.
    @staticmethod
    def validate_date_format(date_text: str) -> bool:
        if not isinstance(date_text, str) or len(date_text) != 10:
            return False
        parts = date_text.split("-")
        if len(parts) != 3:
            return False
        year, month, day = parts
        if not (len(year) == 4 and len(month) == 2 and len(day) == 2):
            return False
        if not (year.isdigit() and month.isdigit() and day.isdigit()):
            return False
        try:
            datetime.strptime(date_text, "%Y-%m-%d")
            return True
        except ValueError:
            return False

    # Belirtilen ön ek ve kod kurallarına göre kimlik metnini doğrular.
    @staticmethod
    def validate_identifier(identifier: str, prefix: str) -> bool:
        if not isinstance(identifier, str) or not isinstance(prefix, str) or not prefix:
            return False
        expected_prefix = f"{prefix}-"
        if not identifier.startswith(expected_prefix):
            return False

        code_part = identifier[len(expected_prefix) :]
        if not (2 <= len(code_part) <= 20):
            return False

        for ch in code_part:
            if ch.isascii() and ch.isalnum():
                continue
            if ch in ("_", "-"):
                continue
            return False

        return True

    # Alt sınıfların uygulaması gereken müdahale yürütme soyut metodu.
    @abstractmethod
    def execute_response(self) -> dict[str, object]:
        pass

    # Alt sınıfların uygulaması gereken efor puanı hesaplama soyut metodu.
    @abstractmethod
    def calculate_effort_score(self) -> float:
        pass

    # Alt sınıfların uygulaması gereken oyun kitabı adımı üretme soyut metodu.
    @abstractmethod
    def generate_playbook_step(self) -> str:
        pass

    # Aksiyonun okunabilir özet metnini döndürür.
    def __str__(self) -> str:
        return (
            f"[{self.__class__.__name__}] {self._action_id} "
            f"(Olay: {self._incident_id}, Sorumlu: {self._assignee}, Durum: {self._status})"
        )