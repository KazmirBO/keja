#!/usr/bin/env bash
# Rebuilds the bundled terminal font app/ui/src/fonts/iosevka-term-nerd/*.woff2: Iosevka Term Nerd
# Font Mono from the Nerd Fonts release, cut down to the characters a terminal shows (Latin, Greek,
# Cyrillic, punctuation, box drawing, blocks, braille, symbols) and all the Nerd Fonts icons.
# The full font has about 14 MB per weight; the subset is what makes bundling it acceptable.
# Needs curl, tar with xz and `pyftsubset` from fonttools with brotli (e.g. `pip install fonttools brotli`).
# Usage: scripts/subset-iosevka-term-nerd.sh
set -euo pipefail
cd "$(dirname "$0")/.."

version="v3.5.1"
sha256="054a4a369cdcc5d57e9bc91ea56dfefd66c71c253dcb0c0d7b72c0810373da26"
out="app/ui/src/fonts/iosevka-term-nerd"

# Text: Latin (with Extended-A/B and Additional), IPA, combining marks, Greek, Cyrillic, general
# punctuation, super- and subscripts, currency, letterlike, number forms, arrows, math, technical,
# control pictures, enclosed alphanumerics, box drawing, blocks, geometric shapes, symbols,
# dingbats, braille (graphs in btop and the like), legacy computing and the replacement character.
text="U+0000-024F,U+0250-036F,U+0370-03FF,U+0400-052F,U+1E00-1EFF,U+2000-206F,U+2070-20CF,U+2100-218F,U+2190-23FF,U+2400-24FF,U+2500-25FF,U+2600-27BF,U+27C0-27FF,U+2800-28FF,U+2900-2BFF,U+1FB00-1FBFF,U+FFFD"
# Icons: the private use area of the BMP (Powerline, Devicons, Font Awesome, Codicons, Octicons,
# Seti, Weather, Font Logos, Pomicons) and Material Design in plane 15.
icons="U+E000-F8FF,U+F0000-F1FFF"
# Only the features needed to place combining marks; xterm.js draws cell by cell, so ligatures and
# contextual alternates would only add size. All name records stay, with the copyright and the
# license (OFL 1.1 accepts them as the notice inside the font file).
features="ccmp,locl,mark,mkmk"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

curl -fsSL -o "$work/font.tar.xz" "https://github.com/ryanoasis/nerd-fonts/releases/download/$version/IosevkaTerm.tar.xz"
echo "$sha256  $work/font.tar.xz" | sha256sum -c -
tar -xJf "$work/font.tar.xz" -C "$work" IosevkaTermNerdFontMono-Regular.ttf IosevkaTermNerdFontMono-Bold.ttf LICENSE.md

for weight in Regular Bold; do
  pyftsubset "$work/IosevkaTermNerdFontMono-$weight.ttf" \
    --unicodes="$text,$icons" \
    --layout-features="$features" \
    --name-IDs='*' \
    --flavor=woff2 \
    --output-file="$out/IosevkaTermNerdFontMono-$weight.woff2"
done
cp "$work/LICENSE.md" "$out/OFL.md"
ls -l "$out"
