"""Isolation check: tests must not write into the installed package."""

import tempfile
from pathlib import Path

from homeassistant.core import HomeAssistant


async def test_config_dir_is_temporary(hass: HomeAssistant) -> None:
    """The config dir lives under the system temp dir, never inside .venv."""
    config_dir = Path(hass.config.config_dir).resolve()
    assert config_dir.is_relative_to(Path(tempfile.gettempdir()).resolve())
    assert ".venv" not in config_dir.parts
