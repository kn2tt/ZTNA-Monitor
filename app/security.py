def calculate_risk(device):

    if not device.get("authorized"):
        return "high"

    if device.get("updateAvailable"):
        return "medium"

    return "low"


def calculate_event(device, previous_connected=None):

    connected = device.get("connectedToControl")

    if previous_connected is None:

        return "login" if connected else "logout"

    if connected and previous_connected is False:
        return "login"

    if not connected and previous_connected is True:
        return "logout"

    if connected:
        return "connected"

    return "disconnected"