#!/usr/bin/env python3
"""Check repository documentation and prepare pages for the separate GitHub wiki."""

from argparse import ArgumentParser
from pathlib import Path
import re
from urllib.parse import quote, unquote, urlsplit
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parents[1]
WIKI = ROOT / 'wiki'
REPOSITORY = 'https://github.com/blueokanna/Corduit'
RAW_REPOSITORY = 'https://raw.githubusercontent.com/blueokanna/Corduit/main'
CAT = WIKI / 'assets' / 'switch-cat.gif'
LINK = re.compile(r'(?<=\]\()[^()\s]+(?=\))|(?<=<img align="right" src=")[^"\s]+(?=")')
HEADING = re.compile(r'^#{1,6}\s+(.+)$')


def lines(text):
    """Leave fenced code blocks intact, including embedded Markdown snippets."""
    fence = None
    for line in text.splitlines(keepends=True):
        stripped = line.lstrip()
        if fence is None and stripped.startswith(('```', '~~~')):
            fence = stripped[:3]
        elif fence and stripped.startswith(fence):
            fence = None
            yield line, False
            continue
        yield line, fence is None


def headings(text):
    result = set()
    for line, prose in lines(text):
        if prose and (match := HEADING.match(line)):
            name = re.sub(r'[^\w -]', '', match[1].strip().lower()).replace(' ', '-')
            suffix = 0
            slug = name
            while slug in result:
                suffix += 1
                slug = f'{name}-{suffix}'
            result.add(slug)
    return result


def page_id(path):
    return path.stem.replace('.', '-')


def render(path, text, anchors):
    def replace(match):
        href = match[0]
        url = urlsplit(href)
        if url.scheme or url.netloc:
            return href
        target = (path.parent / unquote(url.path)).resolve() if url.path else path
        if not target.is_relative_to(ROOT) or not target.exists():
            raise ValueError(f'{path.name} links to missing source {href}')
        if url.fragment and target in anchors and unquote(url.fragment) not in anchors[target]:
            raise ValueError(f'{path.name} links to missing heading {href}')
        if not url.path:
            return href
        if target.parent == WIKI and target in anchors:
            base = f'{REPOSITORY}/wiki/{page_id(target)}'
        elif target.suffix in ('.png', '.webp', '.gif'):
            base = f'{RAW_REPOSITORY}/{quote(target.relative_to(ROOT).as_posix())}'
        else:
            kind = 'tree' if target.is_dir() else 'blob'
            base = f'{REPOSITORY}/{kind}/main/{quote(target.relative_to(ROOT).as_posix())}'
        return base + href[len(url.path):]

    return ''.join(LINK.sub(replace, line) if prose else line for line, prose in lines(text))


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='validate links without writing the wiki archive')
    args = parser.parse_args()
    paths = sorted(WIKI.glob('*.md')) + sorted(ROOT.glob('README*.md'))
    pages = {path: path.read_text(encoding='utf-8') for path in paths}
    # The two READMEs and both wiki landing pages share one looping GIF.
    gif = CAT.read_bytes()
    if (not gif.startswith(b'GIF89a')
            or b'NETSCAPE2.0\x03\x01\x00\x00\x00' not in gif
            or gif.count(b'\x21\xf9\x04') < 2):
        raise ValueError('The switch cat requires a looping, multi-frame GIF')
    for name in ('README.md', 'README.zh-CN.md', 'wiki/Home.md', 'wiki/Home.en.md'):
        page = ROOT / name
        href = CAT.relative_to(page.parent).as_posix()
        if href not in LINK.findall(pages[page]):
            raise ValueError(f'{name} is missing the animated switch cat')
    anchors = {path: headings(text) for path, text in pages.items()}
    output = {}
    for path, text in pages.items():
        rendered = render(path, text, anchors)
        if path.parent == WIKI:
            name = page_id(path) + '.md'
            if name in output:
                raise ValueError(f'Duplicate wiki page {name}')
            output[name] = rendered
    print(f'Checked links in {len(paths)} documents')
    if args.check:
        return
    destination = ROOT / 'target' / 'github-wiki.zip'
    destination.parent.mkdir(exist_ok=True)
    with ZipFile(destination, 'w', compression=ZIP_DEFLATED) as archive:
        for name, text in output.items():
            archive.writestr(name, text)
    print(f'Staged {len(output)} wiki pages in {destination}')


if __name__ == '__main__':
    main()
