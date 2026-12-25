"""Look of the page: the stylesheet and the artwork.

All art is original inline SVG, so the page loads no image or font files. The
CSP blocks style attributes, so shapes are coloured with classes only.
"""

STYLE = """
:root{color-scheme:dark;--black:#0a0a1c;--violet:#9b6dff;--cyan:#52d6ff;--text:#e6e8ff}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;color:var(--text);font:15px/1.5 ui-monospace,"Cascadia Mono",Consolas,"Courier New",monospace;background:linear-gradient(#9b6dff1a 1px,transparent 1px) 0 0/32px 32px,linear-gradient(90deg,#9b6dff1a 1px,transparent 1px) 0 0/32px 32px,var(--black)}
.page{max-width:52rem;margin:0 auto;padding:.8rem}
.violet{fill:var(--violet)}.cyan{fill:var(--cyan)}.black{fill:var(--black)}
.line{fill:none;stroke:var(--violet);stroke-width:2}
.line.cyan{fill:none;stroke:var(--cyan)}
.rail{display:none;position:fixed;top:1rem;bottom:1rem;height:calc(100% - 2rem);width:calc(50% - 29rem);pointer-events:none}
.left{left:.8rem}.right{right:.8rem}
@media(min-width:74rem){.rail{display:block}}
.box{position:relative;margin-bottom:1.1rem;padding:1rem 1.1rem 1.3rem;background:#13122b;border:2px solid var(--violet);clip-path:polygon(0 0,calc(100% - 22px) 0,100% 22px,100% 100%,22px 100%,0 calc(100% - 22px))}
.box::before{content:"";position:absolute;top:0;left:0;width:38%;height:6px;background:var(--cyan)}
nav.box{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;background:var(--cyan);border-color:var(--cyan);color:var(--black);padding:.6rem 1.1rem}
nav.box::before{display:none}
nav span{font-weight:700;letter-spacing:.3em;margin-right:auto}
nav a{background:var(--black);color:var(--cyan);padding:.1rem .6rem;font-size:.8rem;text-decoration:none;text-transform:uppercase;clip-path:polygon(8px 0,100% 0,calc(100% - 8px) 100%,0 100%)}
nav a:hover{background:var(--violet);color:var(--black)}
header.box{display:flex;flex-wrap:wrap;gap:1rem;align-items:center}
.title{flex:1 1 18rem}
h1{margin:.3rem 0 .8rem}
h1 svg{display:block;width:100%;max-width:32rem;height:auto;fill:var(--cyan);filter:drop-shadow(3px 3px 0 var(--violet))}
header p{margin:.4rem 0 0}
.tag{display:inline-block;background:var(--violet);color:var(--black);font-weight:700;padding:0 .6rem;font-size:.8rem}
.reticle{flex:0 0 9rem;max-width:9rem;margin:0 auto}
@media(max-width:34rem){.reticle{display:none}}
.barcode{display:block;width:100%;max-width:18rem;height:1.6rem;margin-top:.6rem}
h2{display:flex;align-items:center;gap:.7rem;margin:0 0 .9rem;font-size:1.05rem;letter-spacing:.18em;text-transform:uppercase;color:var(--cyan)}
h2::after{content:"";flex:1;min-width:2rem;height:12px;background:repeating-linear-gradient(-55deg,var(--violet) 0 7px,transparent 7px 13px)}
ul{list-style:none;margin:0;padding:0}
li{margin-bottom:.5rem;padding:.45rem .7rem;background:#0a0a1c;border-left:4px solid var(--violet);overflow-wrap:anywhere}
li:hover{border-left-color:var(--cyan);background:#1e1b42}
a{color:var(--cyan)}
a:focus-visible{outline:3px solid var(--text)}
small{display:block;color:#a9a8d8}
#watchlist{background:var(--cyan);border-color:var(--cyan);color:var(--black)}
#watchlist::before{background:var(--violet)}
#watchlist h2{color:var(--black)}
#watchlist li{background:#85e2ff;border-left-color:var(--black)}
#watchlist li:hover{background:#aeecff;border-left-color:var(--violet)}
#watchlist a,#watchlist small{color:var(--black)}
.down{border:2px dashed var(--violet);background:var(--black);color:var(--text);padding:.4rem .7rem}
"""

# 5x7 pixel letters for the masthead: each row is five bits, left to right.
GLYPHS = {
    "D": (30, 17, 17, 17, 17, 17, 30), "A": (14, 17, 17, 31, 17, 17, 17),
    "I": (31, 4, 4, 4, 4, 4, 31), "L": (16, 16, 16, 16, 16, 16, 31),
    "Y": (17, 17, 10, 4, 4, 4, 4), "-": (0, 0, 0, 31, 0, 0, 0),
    "B": (30, 17, 17, 30, 17, 17, 30), "R": (30, 17, 17, 30, 20, 18, 17),
    "E": (31, 16, 16, 30, 16, 16, 31), "F": (31, 16, 16, 30, 16, 16, 16),
}


def pixel_text(word):
    path = "".join(f"M{i * 6 + x} {y}h1v1h-1z"
                   for i, letter in enumerate(word)
                   for y, row in enumerate(GLYPHS[letter])
                   for x in range(5) if row & (16 >> x))
    return (f'<svg viewBox="0 0 {len(word) * 6 - 1} 7" role="img" aria-label="{word.lower()}" '
            f'shape-rendering="crispEdges"><path d="{path}"/></svg>')


def shape(points, css):
    return f'<polygon class="{css}" points="{" ".join(f"{x},{y}" for x, y in points)}"/>'


def svg(css, box, body):
    return f'<svg class="{css}" viewBox="{box}" aria-hidden="true">{body}</svg>'


def spine():
    """A mechanical backbone: mirrored blade ribs, widest a third of the way down."""
    parts = ['<path class="line" d="M100 0V640"/>']
    for i in range(23):
        y = 30 + i * 25
        width = 38 + (i * 9 if i < 7 else 62 - (i - 6) * 3)
        colour = "cyan" if 7 <= i < 18 else "violet"
        for side in (-1, 1):
            def at(dx, dy):
                return 100 + side * dx, y + dy
            parts.append(shape([at(5, 0), at(width * .6, -5), at(width, -22),
                                at(width * .8, -2), at(width * .5, 8), at(5, 12)], colour))
        parts.append(shape([(92, y + 2), (100, y - 6), (108, y + 2), (100, y + 16)], "black"))
        parts.append(shape([(96, y + 3), (100, y - 1), (104, y + 3), (100, y + 10)], colour))
    return svg("rail left", "0 0 200 640", "".join(parts))


def reticle(css="reticle"):
    return svg(css, "0 0 100 100",
               shape([(30, 4), (70, 4), (96, 30), (96, 70), (70, 96), (30, 96), (4, 70), (4, 30)], "line")
               + '<circle class="line cyan" cx="50" cy="50" r="26"/>'
               + '<path class="line" d="M50 12V38M50 62V88M12 50H38M62 50H88"/>'
               + shape([(50, 43), (57, 50), (50, 57), (43, 50)], "cyan"))


def barcode():
    x, bars = 0, []
    for i, width in enumerate((3, 1, 2, 5, 1, 1, 4, 2, 1, 3, 6, 1, 2, 2, 5, 1, 3, 1, 4, 2) * 2):
        bars.append(f'<rect class="{"cyan" if i % 7 else "violet"}" x="{x}" width="{width}" height="20"/>')
        x += width + 2
    return f'<svg class="barcode" viewBox="0 0 {x} 20" preserveAspectRatio="none" aria-hidden="true">{"".join(bars)}</svg>'


def hud():
    """The right-hand margin: a stack of instrument panels."""
    parts = ['<path class="line cyan" d="M20 20H150L180 50V150"/>']
    parts += [f'<rect class="{"violet" if i % 3 else "cyan"}" x="30" y="{50 + i * 16}" '
              f'width="{120 - (i * 37) % 80}" height="8"/>' for i in range(6)]
    parts.append('<g transform="translate(40 170) scale(1.2)">'
                 '<circle class="line" cx="50" cy="50" r="46" stroke-dasharray="5 6"/>'
                 '<circle class="line cyan" cx="50" cy="50" r="30"/>'
                 '<path class="line" d="M50 0V100M0 50H100"/></g>')
    parts += [shape([(30 + i * 22, 320), (44 + i * 22, 320), (24 + i * 22, 362), (10 + i * 22, 362)],
                    "violet" if i < 4 else "cyan") for i in range(7)]
    parts.append(shape([(100, 390), (145, 465), (55, 465)], "cyan"))
    parts.append('<path class="black" d="M95 415h10l-2 28h-6zM96 450h8v8h-8z"/>')
    parts.append('<rect class="line" x="30" y="490" width="56" height="56"/>'
                 '<path class="line" d="M30 490l56 56M86 490l-56 56"/>')
    parts.append(shape([(110, 500), (175, 500), (160, 536), (95, 536)], "line cyan"))
    parts += [f'<path class="line" d="M{20 + i * 12} 600l14 -28"/>' for i in range(14)]
    return svg("rail right", "0 0 200 640", "".join(parts))
