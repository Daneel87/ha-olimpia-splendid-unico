"""Climate entity per Olimpia Splendid Unico."""

import logging
from typing import Any

from homeassistant.components.climate import (
    ATTR_HVAC_MODE,
    ClimateEntity,
    ClimateEntityFeature,
    HVACMode,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import ATTR_TEMPERATURE, UnitOfTemperature
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import (
    DOMAIN,
    MODE_DEVICE_TO_HA,
    MODE_HA_TO_DEVICE,
    FAN_DEVICE_TO_HA,
    FAN_HA_TO_DEVICE,
)
from .coordinator import OlimpiaCoordinator
from .olimpia.enums import Mode, Fan

_LOGGER = logging.getLogger(__name__)

# HA 2026.11 ha rinominato le proprietà di temperatura con prefisso native_:
# i vecchi nomi loggano un warning e verranno rimossi in 2027.11.
# Sulle versioni precedenti esistono solo i vecchi nomi.
_HAS_NATIVE_TEMP = hasattr(ClimateEntity, "native_current_temperature")


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Olimpia Splendid climate entity."""
    coordinator: OlimpiaCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([OlimpiaClimateEntity(coordinator, entry)])


class OlimpiaClimateEntity(CoordinatorEntity[OlimpiaCoordinator], ClimateEntity):
    """Climate entity per Olimpia Splendid Unico."""

    _attr_has_entity_name = True
    _attr_name = None
    if _HAS_NATIVE_TEMP:
        _attr_native_temperature_unit = UnitOfTemperature.CELSIUS
    else:
        _attr_temperature_unit = UnitOfTemperature.CELSIUS
    _attr_hvac_modes = [
        HVACMode.OFF,
        HVACMode.HEAT,
        HVACMode.COOL,
        HVACMode.DRY,
        HVACMode.FAN_ONLY,
        HVACMode.AUTO,
    ]
    _attr_fan_modes = ["low", "medium", "high", "auto"]
    _attr_min_temp = 15
    _attr_max_temp = 30
    _attr_target_temperature_step = 1.0
    _attr_supported_features = (
        ClimateEntityFeature.TARGET_TEMPERATURE
        | ClimateEntityFeature.FAN_MODE
    )

    def __init__(
        self, coordinator: OlimpiaCoordinator, entry: ConfigEntry
    ) -> None:
        super().__init__(coordinator)
        self._entry = entry
        creds = entry.data.get("credentials", {})
        device_uid = creds.get("device_uid", entry.entry_id)
        self._attr_unique_id = device_uid
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, device_uid)},
            name=entry.data.get("device_name", "Olimpia Splendid Unico"),
            manufacturer="Olimpia Splendid",
            model=entry.data.get("device_model", "Unico"),
            sw_version=entry.data.get("device_fw_version"),
        )

    @property
    def _data(self) -> dict:
        return self.coordinator.data or {}

    @property
    def hvac_mode(self) -> HVACMode:
        if not self._data.get("power"):
            return HVACMode.OFF
        mode = self._data.get("mode")
        return MODE_DEVICE_TO_HA.get(mode, HVACMode.AUTO)

    @property
    def native_current_temperature(self) -> float | None:
        return self._data.get("room_temp")

    @property
    def native_target_temperature(self) -> float | None:
        return self._data.get("set_temp")

    if not _HAS_NATIVE_TEMP:
        current_temperature = native_current_temperature
        target_temperature = native_target_temperature

    @property
    def fan_mode(self) -> str | None:
        fan = self._data.get("fan")
        return FAN_DEVICE_TO_HA.get(fan)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"scheduler_active": bool(self._data.get("scheduler"))}

    def _optimistic_update(self, **fields) -> None:
        """Aggiorna coordinator data ottimisticamente dopo un comando."""
        if self.coordinator.data:
            data = dict(self.coordinator.data)
            data.update(fields)
            self.coordinator.async_set_updated_data(data)

    def _hvac_settings(self, hvac_mode: HVACMode) -> tuple[dict, dict]:
        """Traduce un HVACMode in settaggi batch + campi optimistic."""
        if hvac_mode == HVACMode.OFF:
            return {"power": False}, {"power": False, "scheduler": False}
        device_mode = MODE_HA_TO_DEVICE.get(hvac_mode)
        if device_mode is None:
            return {}, {}
        settings: dict[str, Any] = {"mode": Mode(device_mode)}
        if not self._data.get("power"):
            settings["power"] = True
        return settings, {"power": True, "mode": device_mode}

    async def async_set_hvac_mode(self, hvac_mode: HVACMode) -> None:
        settings, optimistic = self._hvac_settings(hvac_mode)
        if not settings:
            return
        # Optimistic subito: il batch può attendere la conferma del
        # power-on fino a 25s; lo stato reale (0x61) arriva a fine batch
        self._optimistic_update(**optimistic)
        await self.coordinator.async_queue_setting(**settings)

    async def async_set_temperature(self, **kwargs: Any) -> None:
        settings: dict[str, Any] = {}
        optimistic: dict[str, Any] = {}
        hvac_mode = kwargs.get(ATTR_HVAC_MODE)
        if hvac_mode is not None:
            settings, optimistic = self._hvac_settings(hvac_mode)
        temp = kwargs.get(ATTR_TEMPERATURE)
        if temp is not None and settings.get("power") is not False:
            settings["temp"] = temp
            optimistic["set_temp"] = temp
        if not settings:
            return
        self._optimistic_update(**optimistic)
        await self.coordinator.async_queue_setting(**settings)

    async def async_set_fan_mode(self, fan_mode: str) -> None:
        device_fan = FAN_HA_TO_DEVICE.get(fan_mode)
        if device_fan is not None:
            self._optimistic_update(fan=device_fan)
            await self.coordinator.async_queue_setting(fan=Fan(device_fan))
