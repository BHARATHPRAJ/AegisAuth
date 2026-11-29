from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class BrowserTelemetry(BaseModel):
    model_config = ConfigDict(extra="ignore")

    webdriver: bool = False
    interaction_ms: int | None = Field(default=None, ge=0, le=600_000)
    interaction_events: int = Field(default=0, ge=0, le=1000)
    plugin_count: int | None = Field(default=None, ge=0, le=100)
    viewport_width: int | None = Field(default=None, ge=0, le=10000)
    viewport_height: int | None = Field(default=None, ge=0, le=10000)
    honeypot_filled: bool = False


class SimulationBatchRequest(BaseModel):
    count: int = Field(default=10, ge=3, le=25)
    profile: Literal["random", "headless", "form_filler", "human", "custom"] = "random"
    custom_signals: BrowserTelemetry | None = None
