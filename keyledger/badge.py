"""Shields.io-style SVG badge, no network calls."""

from __future__ import annotations

from xml.sax.saxutils import escape, quoteattr

__all__ = ["render_badge", "COLOR_SCALE"]


def _attr(text: str) -> str:
    """Escape for an XML attribute *including* the surrounding quotes."""
    return quoteattr(text)

# Red -> amber -> green, keyed by readiness band.
COLOR_SCALE = [
    (80, "#2f855a"),
    (50, "#b7791f"),
    (0, "#c53030"),
]


def _color(readiness: int) -> str:
    for floor, color in COLOR_SCALE:
        if readiness >= floor:
            return color
    return COLOR_SCALE[-1][1]


def _text_width(text: str, size: int = 11) -> int:
    """Approximate Verdana advance widths.  Good enough for a badge."""
    wide = set("mwMW@%")
    narrow = set("iljtfrI.,:;'|!")
    total = 0
    for char in text:
        if char in wide:
            total += size
        elif char in narrow:
            total += int(size * 0.45)
        elif char.isupper():
            total += int(size * 0.72)
        else:
            total += int(size * 0.60)
    return total


def render_badge(readiness: int, label: str = "keyledger", message: str | None = None) -> str:
    """Return a standalone SVG badge."""
    readiness = max(0, min(100, int(readiness)))
    message = message if message is not None else "%d%% PQC ready" % readiness

    pad = 6
    label_width = _text_width(label) + pad * 2
    message_width = _text_width(message) + pad * 2
    total_width = label_width + message_width

    # Attribute values need quoteattr (escape alone leaves a bare " which
    # breaks the SVG); text nodes only need escape.  Build the attribute from
    # escaped pieces so nothing is escaped twice -- "&amp;lt;" would be read
    # aloud by a screen reader as "ampersand l t".
    # quoteattr escapes &, <, > itself and picks a quote character that avoids
    # escaping the one already inside the text.  Feeding it pre-escaped text
    # would produce "&amp;lt;" and a screen reader would read the entity aloud.
    aria_label = quoteattr("%s: %s" % (label, message))
    title = escape("%s: %s" % (label, message))

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="20" '
        f"role=\"img\" aria-label={aria_label}>"
        f"<title>{title}</title>"
        "<linearGradient id=\"s\" x2=\"0\" y2=\"100%\">"
        '<stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
        '<stop offset="1" stop-opacity=".1"/>'
        "</linearGradient>"
        '<g shape-rendering="crispEdges">'
        f'<rect width="{total_width}" height="20" fill="#555"/>'
        f'<rect x="{label_width}" width="{message_width}" height="20" fill="{_color(readiness)}"/>'
        f'<rect width="{total_width}" height="20" fill="url(#s)"/>'
        "</g>"
        '<g fill="#fff" text-anchor="middle" '
        'font-family="Verdana,DejaVu Sans,Geneva,sans-serif" font-size="11">'
        f'<text x="{label_width / 2}" y="14">{escape(label)}</text>'
        f'<text x="{label_width + message_width / 2}" y="14">{escape(message)}</text>'
        "</g>"
        "</svg>"
    )
