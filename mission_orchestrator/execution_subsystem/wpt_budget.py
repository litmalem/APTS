"""Conservative accounting for a completed, sanitized bounded web collection."""
from adapters.profile_contract import validate_profile


def completed_request_cost(observation, reserved):
    """Unknown/legacy/invalid results retain their complete reservation.

    Accepts both the bounded fingerprint/enumeration observation and the WS-DISC
    surface-discovery result; either carries ``scan_metrics.requests_performed``.
    """
    try:
        try:
            validate_profile(observation)
        except (ValueError, TypeError, KeyError, AttributeError):
            from adapters.surface_discovery_contract import validate_discovery
            validate_discovery(observation)
        count = observation['scan_metrics']['requests_performed']
        if type(reserved) is int and 1 <= count <= reserved:
            return count
    except (ValueError, TypeError, KeyError, AttributeError):
        pass
    return reserved
