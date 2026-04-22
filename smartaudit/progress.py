import json
import sys
import time


def emit(event_type: str, message: str, data: dict = None):
    """
    Emit a structured progress event to stdout.
    event_type: STARTED | PHASE | FINDING | WARNING | COMPLETE | ERROR
    """
    event = {
        "t": round(time.time(), 2),
        "type": event_type,
        "msg": message,
        "data": data or {}
    }
    print(json.dumps(event), flush=True)
