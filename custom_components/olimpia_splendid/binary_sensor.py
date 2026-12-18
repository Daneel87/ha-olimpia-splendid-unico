"""Binary sensor per Olimpia Splendid Unico — allarme attivo (problem)."""

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import OlimpiaCoordinator


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coordinator: OlimpiaCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([OlimpiaProblemBinarySensor(coordinator, entry)])


class OlimpiaProblemBinarySensor(
    CoordinatorEntity[OlimpiaCoordinator], BinarySensorEntity
):
    """On quando il device segnala un codice allarme diverso da 0."""

    _attr_has_entity_name = True
    _attr_device_class = BinarySensorDeviceClass.PROBLEM

    def __init__(
        self, coordinator: OlimpiaCoordinator, entry: ConfigEntry
    ) -> None:
        super().__init__(coordinator)
        creds = entry.data.get("credentials", {})
        device_uid = creds.get("device_uid", entry.entry_id)
        self._attr_unique_id = f"{device_uid}_problem"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, device_uid)},
        )

    @property
    def is_on(self) -> bool | None:
        data = self.coordinator.data
        code = data.get("alarm") if data else None
        if code is None:
            return None
        return code != 0
