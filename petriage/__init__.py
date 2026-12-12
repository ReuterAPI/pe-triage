"""petriage — static PE triage from raw bytes.

    from petriage import pe, heuristics
    image = pe.parse(open(path, "rb").read(), path)
    report = heuristics.analyse(image)
"""

from .heuristics import Finding, Report, analyse
from .pe import PE, Section, ParseError, entropy, parse

__all__ = [
    "PE",
    "Section",
    "ParseError",
    "entropy",
    "parse",
    "Finding",
    "Report",
    "analyse",
]
__version__ = "0.1.0"
