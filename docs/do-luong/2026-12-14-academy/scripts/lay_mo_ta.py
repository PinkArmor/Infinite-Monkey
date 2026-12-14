"""Lấy tên, mức và đoạn mô tả công khai của từng bài thực hành: nguồn của nhãn."""

import html
import json
import re
import sys

import requests

import academy

LABS = json.loads(open(sys.argv[1], encoding="utf-8").read())
out = {}
for key, path in LABS.items():
    page = requests.get(academy.ACADEMY + path, timeout=60, headers={"User-Agent": academy.UA})
    title = re.search(r"<h1[^>]*>(.*?)</h1>", page.text, re.S)
    level = re.search(r'widget-container-labelevel[^>]*>.*?<span>(\w+)</span>', page.text, re.S)
    body = page.text.split('widget-lab-id="', 1)[-1]
    paragraphs = re.findall(r"<p>(.*?)</p>", body, re.S)[:6]
    clean = [html.unescape(re.sub(r"<[^>]+>", "", p)).strip() for p in paragraphs]
    out[key] = {
        "path": path,
        "title": html.unescape(re.sub(r"<[^>]+>", "", title.group(1))).strip() if title else "",
        "level": level.group(1) if level else "",
        "description": [" ".join(c.split()) for c in clean if c],
    }
    print(key, "|", out[key]["title"], "|", out[key]["level"], flush=True)
json.dump(out, open(sys.argv[2], "w", encoding="utf-8"), ensure_ascii=False, indent=1)
