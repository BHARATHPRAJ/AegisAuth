from collections.abc import Mapping
from typing import Any


def honeypot_assessment() -> dict[str, Any]:
    return {
        "score": 100,
        "level": "high",
        "decision": "Block this browser request",
        "signals": ["Filled in a hidden trap field that only bots can see (+100)."],
    }


def browser_risk_score(telemetry: Mapping[str, Any]) -> int:
    return int(assess_browser(telemetry)["score"])


def assess_browser(telemetry: Mapping[str, Any], block_threshold: int = 50) -> dict[str, Any]:
    score = 0
    signals: list[str] = []

    if telemetry.get("webdriver") is True:
        score += 35
        signals.append("Browser says it is being driven by a program (+35).")

    interaction_ms = telemetry.get("interaction_ms")
    if isinstance(interaction_ms, (int, float)) and interaction_ms < 100:
        score += 20
        signals.append("Form was filled in faster than a person can type (+20).")

    interaction_events = telemetry.get("interaction_events")
    if isinstance(interaction_events, int) and interaction_events == 0:
        score += 5
        signals.append(
            "No mouse, keyboard, or typing was noticed (+5). Password managers can cause this too."
        )

    plugin_count = telemetry.get("plugin_count")
    if isinstance(plugin_count, int) and plugin_count == 0:
        score += 3
        signals.append("Browser reports no add-ons at all, which is unusual (+3).")

    viewport_width = telemetry.get("viewport_width")
    viewport_height = telemetry.get("viewport_height")
    if (
        isinstance(viewport_width, int)
        and isinstance(viewport_height, int)
        and (
            viewport_width < 100
            or viewport_height < 100
            or viewport_width > 4096
            or viewport_height > 4096
        )
    ):
        score += 15
        signals.append("Screen size is outside what real devices use (+15).")

    score = min(score, 100)
    if score >= block_threshold:
        level = "high"
        decision = "Block this browser request"
    elif score >= 30:
        level = "review"
        decision = "Allow with additional scrutiny"
    else:
        level = "low"
        decision = "Allow this browser request"

    if not signals:
        signals.append("No bot-like clues were found.")
    return {"score": score, "level": level, "decision": decision, "signals": signals}


def honeypot_was_filled(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())
