from app.modules import module_1

from app.modules import module_2

from app.modules import module_3

from app.modules import module_4

asset_service = module_1.AssetService(module_1.AssetRepository())
vulnerability_service = module_2.VulnerabilityService
# incident_service = module_3.IncidentService(module_3.IncidentRepository())
# response_service = module_4.ResponseService(module_4.ResponseRepository())

def setup() -> None:
    vulnerability_service.set_asset_service(asset_service)


if __name__ == "__main__":
    setup()
