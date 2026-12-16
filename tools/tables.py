#!/usr/bin/env python3
"""Extract all HTML tables (and <dl>/<dt><dd> code lists) from a downloaded page into JSON.
Usage: python3 -I tables.py FILE.html  -> prints JSON list of tables (list of rows (list of cells))."""
import json
import sys
from html.parser import HTMLParser


class P(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables = []
        self.stack = []
        self.cell = None
        self.row = None
        self.title = ""
        self.in_title = False
        self.h = None
        self.heads = []
        self.cur_head = ""

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self.stack.append({"head": self.cur_head, "rows": []})
        elif tag == "tr" and self.stack:
            self.row = []
        elif tag in ("td", "th") and self.row is not None:
            self.cell = []
        elif tag == "br" and self.cell is not None:
            self.cell.append(" ")
        elif tag in ("h1", "h2", "h3", "h4"):
            self.h = []
        elif tag == "title":
            self.in_title = True

    def handle_endtag(self, tag):
        if tag == "table" and self.stack:
            self.tables.append(self.stack.pop())
        elif tag == "tr" and self.row is not None and self.stack:
            self.stack[-1]["rows"].append(self.row)
            self.row = None
        elif tag in ("td", "th") and self.cell is not None and self.row is not None:
            self.row.append(" ".join("".join(self.cell).split()))
            self.cell = None
        elif tag in ("h1", "h2", "h3", "h4") and self.h is not None:
            self.cur_head = " ".join("".join(self.h).split())
            self.h = None
        elif tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)
        if self.h is not None:
            self.h.append(data)
        if self.in_title:
            self.title += data


def main():
    p = P()
    with open(sys.argv[1], encoding="utf-8", errors="replace") as f:
        p.feed(f.read())
    json.dump({"title": p.title.strip(), "tables": p.tables}, sys.stdout, ensure_ascii=False, indent=0)


if __name__ == "__main__":
    main()
