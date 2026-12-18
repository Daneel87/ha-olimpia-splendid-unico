"""Costanti per l'integrazione Olimpia Splendid Unico."""

from homeassistant.components.climate import (
    HVACMode,
)

DOMAIN = "olimpia_splendid"

DEFAULT_PORT = 2000
SCAN_INTERVAL = 30

# Mapping mode device → HVACMode HA
MODE_DEVICE_TO_HA = {
    0: HVACMode.HEAT,
    1: HVACMode.COOL,
    2: HVACMode.DRY,
    3: HVACMode.FAN_ONLY,
    4: HVACMode.AUTO,
}

MODE_HA_TO_DEVICE = {v: k for k, v in MODE_DEVICE_TO_HA.items()}

# Mapping fan device → stringa HA
FAN_DEVICE_TO_HA = {
    0: "low",
    1: "medium",
    2: "high",
    3: "auto",
}

FAN_HA_TO_DEVICE = {v: k for k, v in FAN_DEVICE_TO_HA.items()}

# Codici allarme (ClimaStateEvent byte 0, bit 1-6) → chiave di traduzione.
# Fonte: stringhe ac_alarm_<N> dell'app ufficiale (AlarmWidget).
ALARM_NONE = "none"
ALARM_OTHER = "other"
ALARM_CODES = {
    0: ALARM_NONE,
    1: "outdoor_temp_sensor_fault",
    2: "outdoor_coil_temp_sensor_fault",
    3: "discharge_temp_sensor_fault",
    4: "phase_current_protection",
    5: "ipm_communication_error",
    6: "overcurrent",
    7: "compressor_no_load",
    8: "dc_voltage_out_of_range",
    9: "current_sensor_fault",
    10: "outdoor_coil_temp_too_high",
    11: "ipm_protection",
    12: "ipm_eeprom_error",
    13: "discharge_temp_too_high",
    14: "room_temp_sensor_fault",
    15: "indoor_coil_temp_sensor_fault",
    16: "indoor_coil_temp_too_low",
    17: "indoor_coil_temp_too_high",
    18: "mains_voltage_alarm",
    19: "indoor_fan_malfunction",
    20: "condensate_max_level",
    21: "idu_eeprom_error",
    22: "heat_exchanger_temp_alarm",
    23: "enable_input_open",
    24: "condensate_pump_warning",
    25: "dirty_filter",
    26: "cloud_communication_error",
}
ALARM_OPTIONS = [*ALARM_CODES.values(), ALARM_OTHER]
