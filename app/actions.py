import os
import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("TAILSCALE_API_KEY")
TAILNET = os.getenv("TAILNET")


def expire_device(device_id):
    """
    Expira/desautoriza un nodo.
    """

    url = (
        f"https://api.tailscale.com/api/v2/"
        f"device/{device_id}/expire"
    )

    response = requests.post(
        url,
        auth=(API_KEY, "")
    )

    return response.status_code == 200