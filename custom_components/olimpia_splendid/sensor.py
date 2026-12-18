"""Sensor entity per Olimpia Splendid Unico — codice allarme del device."""

from homeassistant.components.sensor import SensorDeviceClass, SensorEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import ALARM_CODES, ALARM_OPTIONS, ALARM_OTHER, DOMAIN
from .coordinator import OlimpiaCoordinator


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    coordinator: OlimpiaCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([OlimpiaAlarmSensor(coordinator, entry)])


class OlimpiaAlarmSensor(CoordinatorEntity[OlimpiaCoordinator], SensorEntity):
    """Allarme attivo sul device, come mostrato dall'app ufficiale."""

    _attr_has_entity_name = True
    _attr_translation_key = "alarm"
    _attr_device_class = SensorDeviceClass.ENUM
    _attr_options = ALARM_OPTIONS
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_icon = "mdi:alert-circle-outline"

    def __init__(
        self, coordinator: OlimpiaCoordinator, entry: ConfigEntry
    ) -> None:
        super().__init__(coordinator)
        creds = entry.data.get("credentials", {})
        device_uid = creds.get("device_uid", entry.entry_id)
        self._attr_unique_id = f"{device_uid}_alarm"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, device_uid)},
        )

    @property
    def _code(self) -> int | None:
        data = self.coordinator.data
        return data.get("alarm") if data else None

    @property
    def native_value(self) -> str | None:
        code = self._code
        if code is None:
            return None
        return ALARM_CODES.get(code, ALARM_OTHER)

    @property
    def extra_state_attributes(self) -> dict:
        return {"code": self._code}
