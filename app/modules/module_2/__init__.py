from .base import (
    VulnerabilityBase,
)

from .implementations import (
    SoftwareVulnerability,
    ConfigurationVulnerability,
    WeakPasswordVulnerability,
)

__all__ = [
    "VulnerabilityBase",
    "SoftwareVulnerability",
    "ConfigurationVulnerability",
    "WeakPasswordVulnerability",
]