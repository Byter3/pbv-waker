"""Small, server-side Home Assistant client for climate control.

This module deliberately contains no Flask or browser-facing state.  The Home
Assistant URL and token stay in the server configuration and only normalized
climate data is returned to the application layer.
"""

from copy import deepcopy
from urllib.parse import quote

import requests


CLIMATE_MIN_TEMPERATURE = 17
CLIMATE_MAX_TEMPERATURE = 30
CLIMATE_TEMPERATURE_STEP = 1
CLIMATE_FAN_MODES = ("auto", "level1", "level2", "level3", "level4", "level5")

# Stable public keys keep entity IDs out of write payloads.  Configuration may
# override the fields of these six entries, but it cannot add new public keys.
DEFAULT_CLIMATE_UNITS = {
    "unit1": {
        "key": "unit1",
        "entity_id": "climate.configure_unit_1",
        "name": "Climate Unit 1",
        "room": "Configured Room 1",
    },
    "unit2": {
        "key": "unit2",
        "entity_id": "climate.configure_unit_2",
        "name": "Climate Unit 2",
        "room": "Configured Room 2",
    },
    "unit3": {
        "key": "unit3",
        "entity_id": "climate.configure_unit_3",
        "name": "Climate Unit 3",
        "room": "Configured Room 3",
    },
    "unit4": {
        "key": "unit4",
        "entity_id": "climate.configure_unit_4",
        "name": "Climate Unit 4",
        "room": "Configured Room 4",
    },
    "unit5": {
        "key": "unit5",
        "entity_id": "climate.configure_unit_5",
        "name": "Climate Unit 5",
        "room": "Configured Room 5",
    },
    "unit6": {
        "key": "unit6",
        "entity_id": "climate.configure_unit_6",
        "name": "Climate Unit 6",
        "room": "Configured Room 6",
    },
}


class HomeAssistantError(Exception):
    """Base class for sanitized Home Assistant failures."""


class HomeAssistantConfigurationError(HomeAssistantError):
    """The server-side Home Assistant configuration is missing or invalid."""


class HomeAssistantConnectionError(HomeAssistantError):
    """Home Assistant could not be reached within the configured timeout."""


class HomeAssistantAuthenticationError(HomeAssistantError):
    """Home Assistant rejected the configured credentials."""


class HomeAssistantNotFoundError(HomeAssistantError):
    """The requested Home Assistant resource does not exist."""


class HomeAssistantResponseError(HomeAssistantError):
    """Home Assistant returned an unexpected response."""


def load_climate_units(config):
    """Return the fixed climate allowlist with optional server-side overrides.

    Supported configuration forms are either::

        {"climate_entities": {"unit1": "climate.some_entity"}}

    or::

        {"climate": {"entities": {
            "unit1": {"entity_id": "climate.some_entity", "name": "..."}
        }}}

    Only the six stable keys in ``DEFAULT_CLIMATE_UNITS`` are accepted.  An
    override can change ``entity_id``, ``name`` and ``room``; policy values are
    intentionally not configurable.
    """

    units = deepcopy(DEFAULT_CLIMATE_UNITS)
    if not isinstance(config, dict):
        return units

    overrides = config.get("climate_entities")
    if overrides is None:
        climate_config = config.get("climate", {})
        if isinstance(climate_config, dict):
            overrides = climate_config.get("entities")

    if overrides is None:
        return units
    if not isinstance(overrides, dict):
        raise HomeAssistantConfigurationError("Climate entity overrides must be a mapping.")

    for key, default_unit in units.items():
        override = overrides.get(key)
        if override is None:
            continue

        if isinstance(override, str):
            entity_id = override.strip()
            override_fields = {"entity_id": entity_id}
        elif isinstance(override, dict):
            override_fields = {
                field: override[field]
                for field in ("entity_id", "name", "room")
                if field in override
            }
        else:
            raise HomeAssistantConfigurationError(
                "Each climate entity override must be a string or mapping."
            )

        if "entity_id" in override_fields:
            entity_id = override_fields["entity_id"]
            if not isinstance(entity_id, str) or not entity_id.strip().startswith("climate."):
                raise HomeAssistantConfigurationError(
                    "Climate entity IDs must belong to the climate domain."
                )
            override_fields["entity_id"] = entity_id.strip()

        for field in ("name", "room"):
            if field in override_fields:
                value = override_fields[field]
                if not isinstance(value, str) or not value.strip():
                    raise HomeAssistantConfigurationError(
                        "Climate display names and rooms must be non-empty strings."
                    )
                override_fields[field] = value.strip()

        default_unit.update(override_fields)

    return units


def normalize_climate_state(unit, state):
    """Convert a raw HA climate state to the intentionally narrow UI model."""

    raw_state = None
    attributes = {}
    if isinstance(state, dict):
        raw_state = state.get("state")
        raw_attributes = state.get("attributes")
        if isinstance(raw_attributes, dict):
            attributes = raw_attributes

    available = raw_state not in (None, "unknown", "unavailable")
    is_on = available and raw_state != "off"

    temperature = attributes.get("temperature")
    if isinstance(temperature, bool) or not isinstance(temperature, (int, float)):
        temperature = None
    elif float(temperature).is_integer():
        temperature = int(temperature)

    fan_mode = attributes.get("fan_mode")
    if fan_mode not in CLIMATE_FAN_MODES:
        fan_mode = None

    return {
        "key": unit["key"],
        "name": unit["name"],
        "room": unit["room"],
        "available": available,
        "is_on": is_on,
        "temperature": temperature,
        "fan_mode": fan_mode,
        "min_temperature": CLIMATE_MIN_TEMPERATURE,
        "max_temperature": CLIMATE_MAX_TEMPERATURE,
        "temperature_step": CLIMATE_TEMPERATURE_STEP,
    }


class HomeAssistantClient:
    """Minimal REST client with bounded network calls and sanitized failures."""

    def __init__(self, base_url, token, timeout=(3.05, 8)):
        if not isinstance(base_url, str) or not base_url.strip():
            raise HomeAssistantConfigurationError("Home Assistant URL is missing.")
        if not isinstance(token, str) or not token.strip():
            raise HomeAssistantConfigurationError("Home Assistant token is missing.")

        base_url = base_url.strip().rstrip("/")
        if not base_url.startswith(("http://", "https://")):
            raise HomeAssistantConfigurationError("Home Assistant URL is invalid.")

        self.base_url = base_url
        self.timeout = timeout
        self._headers = {
            "Authorization": "Bearer {}".format(token.strip()),
            "Content-Type": "application/json",
        }

    @classmethod
    def from_config(cls, config):
        if not isinstance(config, dict):
            raise HomeAssistantConfigurationError("Home Assistant configuration is invalid.")
        return cls(config.get("url"), config.get("token"))

    def _request(self, method, path, json_body=None):
        try:
            response = requests.request(
                method,
                "{}{}".format(self.base_url, path),
                headers=self._headers,
                json=json_body,
                timeout=self.timeout,
            )
        except requests.Timeout as exc:
            raise HomeAssistantConnectionError("Home Assistant request timed out.") from exc
        except requests.RequestException as exc:
            raise HomeAssistantConnectionError("Home Assistant is unreachable.") from exc

        if response.status_code in (401, 403):
            raise HomeAssistantAuthenticationError("Home Assistant authentication failed.")
        if response.status_code == 404:
            raise HomeAssistantNotFoundError("Home Assistant resource was not found.")
        if response.status_code < 200 or response.status_code >= 300:
            raise HomeAssistantResponseError("Home Assistant rejected the request.")

        if not response.content:
            return None
        try:
            return response.json()
        except ValueError as exc:
            raise HomeAssistantResponseError("Home Assistant returned invalid JSON.") from exc

    def get_states(self):
        data = self._request("GET", "/api/states")
        if not isinstance(data, list):
            raise HomeAssistantResponseError("Home Assistant returned invalid state data.")
        return data

    def get_state(self, entity_id):
        try:
            data = self._request("GET", "/api/states/{}".format(quote(entity_id, safe="")))
        except HomeAssistantNotFoundError:
            return None
        if not isinstance(data, dict):
            raise HomeAssistantResponseError("Home Assistant returned invalid entity data.")
        return data

    def call_service(self, service, entity_id, **service_data):
        payload = {"entity_id": entity_id}
        payload.update(service_data)
        return self._request("POST", "/api/services/climate/{}".format(service), payload)
