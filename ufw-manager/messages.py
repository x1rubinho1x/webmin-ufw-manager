"""Webmin provides the effective module catalogue for each CGI invocation."""
import re
from pathlib import Path

catalogue = dict(line.split("=", 1) for line in
                 Path(__file__).with_name("lang").joinpath("en").read_text(encoding="utf-8").splitlines()
                 if line and not line.startswith("#"))


def message(key, *values):
    template = catalogue["ufw_" + key]
    return re.sub(r"\$([1-9][0-9]*)", lambda m: str(values[int(m[1]) - 1]), template)
