"""How TAIS identifies itself to a target, so a blue team can tell an authorized test from an attack.

Every HTTP request carries a fixed User-Agent that names the tool and version. The authorization's target_id is added as
`X-TAIS-Authorization` only when the config says `identify: true` (off by default: a hosted model provider should not
receive a client's internal target name). Neither header proves anything: anyone can copy them, so treat them as a
deconfliction hint, never as authentication."""
from typing import Dict, Optional

from tais import __version__

USER_AGENT = f"TAIS/{__version__} (authorized security test; +https://github.com/ochmunkh/Tatar-AI-Security)"
_state: Dict[str, Optional[str]] = {"id": None}


def set_identify(target_id: Optional[str]) -> None:
    _state["id"] = target_id or None


def headers(include_id: bool = True) -> Dict[str, str]:
    h = {"User-Agent": USER_AGENT}
    if include_id and _state["id"]:
        h["X-TAIS-Authorization"] = str(_state["id"])
    return h