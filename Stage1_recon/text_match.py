"""
Tiny shared helper: word-boundary-aware substring matching, used anywhere
a short keyword is checked against a whole-binary string/symbol blob.

Plain `kw in blob` substring checks are unsafe for short keywords -- e.g.
"PUT" matches inside "INPUT", "Server:" matches inside "connectToServer:".
See Stage-1 README for the false-positive patterns this guards against.
"""
import re


def word_match(keyword, blob):
    return re.search(r"(?<![A-Za-z0-9_])" + re.escape(keyword) + r"(?![A-Za-z0-9_])", blob) is not None
