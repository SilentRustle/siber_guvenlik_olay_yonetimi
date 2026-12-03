from app.modules.module_1.base import AssetBase
from app.modules.module_1.implementations import (
    WorkstationAsset,
    ServerAsset,
    NetworkDeviceAsset,
    AssetService,
)
from app.modules.module_1.repository import AssetRepository

from app.modules.module_2 import (
    VulnerabilityBase,
    SoftwareVulnerability,
    ConfigurationVulnerability,
    WeakPasswordVulnerability,
    VulnerabilityServices,
    Repository,
    main as run_vulnerability_demo,
)

# from app.modules.module_3.demo import 

# from app.modules.module_4.demo import run_module_4_demo


def setup_vulnerability_service() -> None:
    VulnerabilityServices._asset_service = AssetService(AssetRepository())


if __name__ == "__main__":
    setup_vulnerability_service()

    # run_vulnerability_demo()
    # run_module_4_demo()
