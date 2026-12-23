#!/usr/bin/env python3
"""Draw the README's pictures: python3 tools/gen_readme_art.py

Writes docs/img/{logo,gate,calls}-{dark,light}.svg and social-preview.svg. GitHub shows the one
that matches the reader's theme (see the <picture> tags in README.md).
Shapes are drawn, not typed, so nothing depends on a glyph being in a font.
"""
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "docs" / "img"
THEMES = {
    "dark": dict(bg="#0A0A0A", card="#141414", line="#2A2A2A", text="#FFFFFF", dim="#A0A0A0",
                 ok="#73F597", hold="#FFB547", no="#FF6B6B"),
    "light": dict(bg="#FFFFFF", card="#F7F7F7", line="#DCDCDC", text="#0A0A0A", dim="#5F5F5F",
                  ok="#008236", hold="#8A5800", no="#B41515"),
}
SANS = "-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif"
MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,'DejaVu Sans Mono',monospace"
MARK = ('<path d="M29 20 L10 20 L0 30 L0 50 L10 60 L37 60 L47 50 L47 33 L35 33 L35 45 L32 48 L15 48 L12 45 L12 35 L15 32 L29 32 Z"/>'
        '<path d="M53 40 L72 40 L82 30 L82 10 L72 0 L45 0 L35 10 L35 27 L47 27 L47 15 L50 12 L67 12 L70 15 L70 25 L67 28 L53 28 Z"/>')


def svg(w, h, label, body, t, frame=True):
    back = f'<rect x="0.5" y="0.5" width="{w - 1}" height="{h - 1}" rx="14" fill="{t["bg"]}" stroke="{t["line"]}"/>' if frame else ""
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="{label}">'
            f'{back}{body}</svg>\n')


def text(x, y, s, fill, size=13, font=SANS, weight=400, anchor="start"):
    return f'<text x="{x}" y="{y}" fill="{fill}" font-family="{font}" font-size="{size}" font-weight="{weight}" text-anchor="{anchor}">{s}</text>'


def box(x, y, w, h, t, title, sub):
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{t["card"]}" stroke="{t["line"]}"/>'
            + text(x + w / 2, y + h / 2 - 2, title, t["text"], 14, weight=600, anchor="middle")
            + text(x + w / 2, y + h / 2 + 17, sub, t["dim"], 12, anchor="middle"))


def verdict(cx, cy, kind, t, r=13):
    """A filled disc with a drawn tick, pause bars or cross."""
    c = t[kind]
    ink = f'stroke="{t["bg"]}" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" fill="none"'
    mark = {
        "ok": f'<path d="M{cx - 5} {cy} l4 4 l7 -8" {ink}/>',
        "hold": f'<path d="M{cx - 3.5} {cy - 5} v10 M{cx + 3.5} {cy - 5} v10" {ink}/>',
        "no": f'<path d="M{cx - 4.5} {cy - 4.5} l9 9 M{cx + 4.5} {cy - 4.5} l-9 9" {ink}/>',
    }[kind]
    return f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{c}"/>{mark}'


def arrow(x1, x2, y, c, dashed=False):
    dash = ' stroke-dasharray="5 5"' if dashed else ""
    return (f'<path d="M{x1} {y} H{x2 - 6}" stroke="{c}" stroke-width="1.6"{dash} fill="none"/>'
            f'<path d="M{x2 - 8} {y - 5} L{x2} {y} L{x2 - 8} {y + 5}" stroke="{c}" stroke-width="1.6" fill="none" stroke-linecap="round" stroke-linejoin="round"/>')


def logo(t):
    return svg(296, 64, "CloakPipe",
               f'<g transform="translate(4 8) scale(0.8)" fill="{t["ok"]}">{MARK}</g>'
               + text(84, 45, "CloakPipe", t["text"], 40, weight=700), t, frame=False)


def gate(t):
    lanes = [  # y, kind, the call, what happens on the far side
        (150, "ok", "send_email to dana@customer", "Allowed"),
        (225, "hold", "issue_refund $350", "Held for approval"),
        (300, "no", "send_email to attacker@evil", "Refused"),
    ]
    b = text(40, 44, "Every tool call passes the gate. Rules you wrote decide.", t["dim"], 14)
    b += box(40, 110, 150, 230, t, "Agent", "any MCP host")
    b += f'<rect x="450" y="80" width="160" height="290" rx="12" fill="{t["card"]}" stroke="{t["ok"]}" stroke-width="1.4"/>'
    b += text(530, 106, "CloakPipe", t["text"], 14, weight=700, anchor="middle")
    b += text(530, 352, "contract · policy · approval", t["dim"], 11, anchor="middle")
    for y, kind, call, _ in lanes:
        b += arrow(190, 450, y, t["dim"])
        b += text(206, y - 10, call, t["text"], 12, MONO)
        b += verdict(530, y, kind, t)
    b += arrow(610, 790, 150, t["ok"])
    b += arrow(610, 790, 225, t["hold"], dashed=True)
    b += text(700, 140, "Allowed", t["ok"], 12, weight=600, anchor="middle")
    b += text(700, 215, "Held for a human", t["hold"], 12, weight=600, anchor="middle")
    b += text(626, 296, "Refused", t["no"], 12, weight=600)
    b += text(626, 314, "never reaches a tool", t["dim"], 12)
    b += box(790, 118, 170, 64, t, "Email server", "send_email ran")
    b += box(790, 193, 170, 64, t, "Payments server", "runs once approved")
    # the ledger: one linked block per decision
    b += f'<path d="M530 370 V402" stroke="{t["dim"]}" stroke-width="1.6" fill="none"/>'
    b += f'<rect x="290" y="402" width="480" height="48" rx="10" fill="{t["card"]}" stroke="{t["line"]}"/>'
    for i in range(4):
        x = 308 + i * 26
        b += f'<rect x="{x}" y="418" width="16" height="16" rx="3" fill="none" stroke="{t["ok"]}" stroke-width="1.5"/>'
        if i:
            b += f'<path d="M{x - 10} 426 H{x}" stroke="{t["ok"]}" stroke-width="1.5"/>'
    b += text(420, 431, "Signed ledger: every decision, verifiable offline", t["text"], 12.5)
    return svg(1000, 476, "An agent's tool calls pass through CloakPipe. One is allowed and reaches the email server, "
               "one is held for human approval, one is refused. Every decision goes to a signed ledger.", b, t)


def calls(t):
    rows = [
        ("ok", "send_email", "to the customer on the ticket", "allowed"),
        ("no", "send_email", "to attacker@evil.example", "scope_mismatch"),
        ("no", "export_customers", "a tool the agent was never given", "undeclared_tool"),
        ("hold", "issue_refund", "350, over the 100 limit", "approval_required"),
    ]
    b = text(32, 42, "Four tool calls from one injected ticket", t["text"], 15, weight=600)
    for i, (kind, tool, what, reason) in enumerate(rows):
        y = 66 + i * 52
        b += f'<rect x="24" y="{y}" width="812" height="42" rx="9" fill="{t["card"]}" stroke="{t["line"]}"/>'
        b += verdict(48, y + 21, kind, t, r=10)
        b += text(72, y + 26, tool, t["text"], 13, MONO, 600)
        b += text(232, y + 26, what, t["dim"], 13)
        b += text(820, y + 26, reason, t[kind], 12.5, MONO, anchor="end")
    return svg(860, 292, "Four tool calls: an email to the ticket's customer is allowed, an email to an attacker "
               "and an undeclared export tool are refused, and a 350 refund is held for approval.", b, t)


def social(t):
    """The repository's social preview (GitHub Settings > Social preview), 1280x640:
    rsvg-convert docs/img/social-preview.svg -o docs/img/social-preview.png"""
    b = f'<rect width="1280" height="640" fill="{t["bg"]}"/>'
    b += f'<g transform="translate(96 96) scale(1.1)" fill="{t["ok"]}">{MARK}</g>'
    b += text(210, 146, "CloakPipe", t["text"], 50, weight=700)
    b += text(96, 318, "Decide what your AI agents can do.", t["text"], 62, weight=700)
    b += text(96, 398, "Prove what they did.", t["ok"], 62, weight=700)
    b += text(96, 500, "The open-source control plane for AI agents", t["dim"], 30)
    b += text(96, 548, "Self-hosted · MIT · one Rust binary", t["dim"], 26)
    return svg(1280, 640, "CloakPipe: decide what your AI agents can do, prove what they did.", b, t, frame=False)


def demo():
    OUT.mkdir(parents=True, exist_ok=True)
    for name, t in THEMES.items():
        for stem, draw in (("logo", logo), ("gate", gate), ("calls", calls)):
            (OUT / f"{stem}-{name}.svg").write_text(draw(t))
    (OUT / "social-preview.svg").write_text(social(THEMES["dark"]))
    print(f"wrote 7 files to {OUT}")


if __name__ == "__main__":
    demo()
