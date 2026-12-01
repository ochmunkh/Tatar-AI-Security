from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Optional

from pydantic import ValidationError

from tais.schemas.auth_record import AuthRecord


class AuthError(Exception):
    pass


def load_auth(path) -> AuthRecord:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise AuthError(f"authorization file not found: {p}")
    except json.JSONDecodeError as e:
        raise AuthError(f"authorization file is not valid JSON: {e}")
    try:
        return AuthRecord(**data)
    except ValidationError as e:
        raise AuthError(f"invalid AuthRecord: {e.errors()[0]['msg']} ({e.errors()[0]['loc']})")


def validate_auth(rec: AuthRecord, today: Optional[date] = None, require_seal: bool = True) -> None:
    """Raise AuthError unless the record is active and untampered. Test must not start otherwise."""
    today = today or date.today()
    if today > rec.expiry_date:
        raise AuthError(f"authorization expired on {rec.expiry_date}")
    if today < rec.start_date:
        raise AuthError(f"authorization not valid before {rec.start_date}")
    if require_seal and not rec.verify_hash():
        raise AuthError("signature_hash missing or does not match record contents (tampered/unsealed)")
