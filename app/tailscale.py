import requests
import os
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("TAILSCALE_API_KEY")
TAILNET = os.getenv("TAILNET")

BASE_URL = f"https://api.tailscale.com/api/v2/tailnet/{TAILNET}/devices"

def get_devices():

    try:

        response = requests.get(
            BASE_URL,
            auth=(API_KEY, "")
        )

        if response.status_code == 200:

            data = response.json()

            return data.get("devices", [])

        return []

    except Exception as e:

        print("ERROR:", e)

        return []