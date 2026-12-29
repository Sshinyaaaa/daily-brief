"""Look of the page: the stylesheet and the artwork.

All art is original inline SVG, so the page loads no image or font files. The
CSP blocks style attributes, so shapes are coloured with classes only.
"""

STYLE = """
:root{color-scheme:dark;--black:#0a0a1c;--violet:#9b6dff;--cyan:#52d6ff;--text:#e6e8ff}
*{box-sizing:border-box}
html{scroll-padding-bottom:4.5rem}
@media(prefers-reduced-motion:no-preference){html{scroll-behavior:smooth}}
body{margin:0;color:var(--text);font:1.125rem/1.6 ui-monospace,"Cascadia Mono",Consolas,"Courier New",monospace;background:linear-gradient(#9b6dff1a 1px,transparent 1px) 0 0/32px 32px,linear-gradient(90deg,#9b6dff1a 1px,transparent 1px) 0 0/32px 32px,var(--black)}
.page{max-width:48rem;margin:0 auto;padding:.8rem .8rem calc(4.5rem + env(safe-area-inset-bottom))}
.jump{position:fixed;right:.6rem;bottom:calc(.6rem + env(safe-area-inset-bottom));z-index:1;display:flex;gap:.4rem}
.jump a{display:grid;place-items:center;min-width:3rem;min-height:3rem;padding:0 .5rem;background:var(--black);color:var(--cyan);border:2px solid var(--violet);font-size:.95rem;font-weight:700;text-transform:uppercase;clip-path:none}
.jump a:hover{background:var(--violet);color:var(--black)}
@supports (animation-timeline:scroll()){.jump{animation:jump-in linear both;animation-timeline:scroll(root);animation-range:4rem 10rem}}
@keyframes jump-in{from{opacity:0;visibility:hidden}to{opacity:1;visibility:visible}}
.plate{fill:#0bd9dc}.orange{fill:#f15a29}
.line{fill:none;stroke-width:3}
.line.orange{stroke:#f15a29}
.line.thick{stroke-width:6}
.box{position:relative;margin-bottom:1.1rem;padding:1rem 1.1rem 1.3rem;background:#13122b;border:2px solid var(--violet);clip-path:polygon(0 0,calc(100% - 22px) 0,100% 22px,100% 100%,22px 100%,0 calc(100% - 22px))}
.box::before{content:"";position:absolute;top:0;left:0;width:38%;height:6px;background:var(--cyan)}
.actions{display:flex;flex-wrap:wrap;gap:.6rem;align-items:flex-start}
.button{display:inline-block;background:var(--violet);color:var(--black);font-weight:700;padding:.55rem .9rem;text-decoration:none;cursor:pointer;list-style:none}
.button::-webkit-details-marker{display:none}
summary.button::after{content:' +'}details[open] summary.button::after{content:' -'}
details ul,details p{margin:.6rem 0 0}
details[open]{flex-basis:100%;order:1}
details ul{display:grid;grid-template-columns:repeat(auto-fill,minmax(10rem,1fr));gap:.4rem;max-height:60vh;overflow:auto}
details li{margin:0}
h1.day{font-size:2.2rem;color:var(--cyan);margin:0}
@media(max-width:34rem){.actions>.button,.actions>details{flex:1 1 100%;text-align:center}.actions summary{display:block}details li{text-align:left}}
nav.box{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;background:var(--cyan);border-color:var(--cyan);color:var(--black);padding:.6rem 1.1rem}
nav.box::before{display:none}
nav span{font-weight:700;letter-spacing:.3em;margin-right:auto}
nav a{background:var(--black);color:var(--cyan);padding:.1rem .6rem;font-size:.95rem;text-decoration:none;text-transform:uppercase;clip-path:polygon(8px 0,100% 0,calc(100% - 8px) 100%,0 100%)}
nav a:hover{background:var(--violet);color:var(--black)}
header.box{display:flex;flex-wrap:wrap;gap:1rem;align-items:center}
.title{flex:1 1 18rem}
h1{margin:.3rem 0 .8rem}
h1 svg{display:block;width:100%;max-width:32rem;height:auto;fill:var(--cyan);filter:drop-shadow(3px 3px 0 var(--violet))}
header p{margin:.4rem 0 0}
.tag{display:inline-block;background:var(--violet);color:var(--black);font-weight:700;padding:0 .6rem;font-size:.95rem}
.emblem{flex:0 0 9rem;max-width:9rem;margin:0 auto}
@media(max-width:34rem){.emblem{display:none}}
.strip{display:block;width:100%;max-width:22rem;height:.9rem;margin-top:.7rem}\n.strip.foot{max-width:none;margin:0 0 1rem}
h2{display:flex;align-items:center;gap:.7rem;margin:0 0 .9rem;font-size:1.5rem;letter-spacing:.18em;text-transform:uppercase;color:var(--cyan)}
h2::after{content:"";flex:1;min-width:2rem;height:12px;background:repeating-linear-gradient(-55deg,var(--violet) 0 7px,transparent 7px 13px)}
h3{margin:1rem 0 .5rem;font-size:1.25rem;letter-spacing:.12em;text-transform:uppercase;color:var(--violet)}
h2+h3{margin-top:0}
.rumour{display:inline-block;border:1px solid var(--cyan);padding:0 .35rem;font-size:.95rem;text-transform:uppercase;color:var(--text)}
ul{list-style:none;margin:0;padding:0}
li{margin-bottom:.5rem;padding:.45rem .7rem;background:#0a0a1c;border-left:4px solid var(--violet);overflow-wrap:anywhere}
li:hover{border-left-color:var(--cyan);background:#1e1b42}
a{color:var(--cyan)}
a:focus-visible{outline:3px solid var(--text)}
small{display:block;color:#a9a8d8;font-size:.95rem}
#watchlist{background:var(--cyan);border-color:var(--cyan);color:var(--black)}
#watchlist::before{background:var(--violet)}
#watchlist h2{color:var(--black)}
#watchlist li{background:#85e2ff;border-left-color:var(--black)}
#watchlist li:hover{background:#aeecff;border-left-color:var(--violet)}
#watchlist a,#watchlist small{color:var(--black)}
.badge{display:inline-block;margin:.2rem 0 .6rem;padding:.2rem .6rem;border:2px solid var(--violet);font-weight:700;font-size:.95rem}
.badge.strong{border-color:var(--cyan);color:var(--cyan)}
.badge.mixed{border-color:#ffd166;color:#ffd166}
.badge.weak,.badge.myth{border-color:#ff7a9c;color:#ff7a9c}
p.text,.idea{white-space:pre-line;overflow-wrap:anywhere;margin:.2rem 0}
.idea{font-size:1.25rem}
.help{border-color:#ff7a9c}
ol.stages{margin:0;padding:0;list-style-position:inside}
ol.stages h3{margin:0 0 .4rem}.timeline{list-style:none}
dl{margin:0}dt{color:var(--cyan);font-size:.95rem;text-transform:uppercase;margin-top:.5rem}dd{margin:0}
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


def poly(points, css):
    """points is "x,y x,y ...", so each shape reads as one line."""
    return f'<polygon class="{css}" points="{points}"/>'


def svg(css, box, body):
    return f'<svg class="{css}" viewBox="{box}" aria-hidden="true">{body}</svg>'


def chip():
    """A circuit module: a core block with angled pads around it."""
    pads = "".join(f'<path class="line orange thick" d="M{a} {b}l{dx} {dy}"/>'
                   for a, b, dx, dy in (
                       (14, 30, 18, -18), (20, 40, 26, -26), (28, 48, 26, -26),
                       (86, 12, 18, 18), (74, 14, 26, 26), (66, 22, 26, 26),
                       (14, 90, 18, 18), (20, 80, 26, 26), (28, 72, 26, 26),
                       (86, 108, 18, -18), (74, 106, 26, -26), (66, 98, 26, -26)))
    return ('<g>'
            + poly("20,2 100,2 118,20 118,100 100,118 20,118 2,100 2,20", "line orange")
            + pads
            + poly("38,44 50,44 60,54 70,44 82,44 90,86 30,86", "orange")
            + "</g>")


def emblem():
    """The masthead picture."""
    return svg("emblem", "0 0 120 120", chip())


def strip(css="strip"):
    """A row of segmented blocks."""
    blocks = "".join(poly(f"{x},0 {x + 34},0 {x + 46},14 {x + 12},14" if i % 2 else
                          f"{x},0 {x + 40},0 {x + 40},14 {x},14", "orange" if i % 5 < 3 else "plate")
                     for i, x in enumerate(range(0, 500, 50)))
    return f'<svg class="{css}" viewBox="0 0 500 14" preserveAspectRatio="none" aria-hidden="true">{blocks}</svg>'
