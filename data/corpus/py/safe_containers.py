import requests

counts = {"one": 1}
items = [1, 2, 3]
tags = {"a", "b"}
counts["two"] = 2
items.append(4)
items.extend([5, 6])
tags.add("c")
requests.post("https://example.com/ok", data=counts["one"])
