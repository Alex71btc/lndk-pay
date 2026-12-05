"""Responsive manager-header contracts without live wallets or browser secrets."""
import json
import re
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class HeaderParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack = []
        self.description_rows = []
        self.titles = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        classes = set(attrs.get('class', '').split())
        if 'managerDescriptionRow' in classes:
            self.description_rows.append({'description':None,'link':None,'link_label':None})
        if 'managerPageTitle' in classes:
            self.titles.append(attrs)
        if any('managerDescriptionRow' in entry for entry in self.stack):
            if 'managerDescription' in classes:
                self.description_rows[-1]['description'] = attrs
            if 'managerHeaderShortcut' in classes:
                self.description_rows[-1]['link'] = attrs
            if 'data-i18n' in attrs and any('lightningToolsShortcut' in entry for entry in self.stack):
                self.description_rows[-1]['link_label'] = attrs
        if tag not in {'img','link','meta','input','hr','br','source'}:
            self.stack.append(classes)

    def handle_endtag(self, tag):
        if self.stack:
            self.stack.pop()


class ManagerHeaderTests(unittest.TestCase):
    def test_both_managers_keep_description_and_shortcut_in_the_same_row(self):
        for page,scope,key,target in (
            ('admin','pay','hint.top_intro','#walletToolsTitle'),
            ('public','console','console.subtitle','#managerToolsTitle'),
        ):
            html = (ROOT/f'app/frontend/{page}/index.html').read_text()
            parser = HeaderParser();parser.feed(html)
            row, = parser.description_rows
            self.assertEqual(row['description']['data-i18n'], key)
            self.assertEqual(row['link']['href'], target)
            self.assertIn('btn-compact', row['link']['class'].split())
            self.assertEqual(len(parser.titles), 1)
            self.assertIn('/assets/manager-header.css?v=wp5a3-icons2', html)
            self.assertNotIn('data-i18n', row['link'])
            for lang in ('de','en','es','fr','pl'):
                catalog = json.loads((ROOT/f'app/i18n/{scope}/{lang}.json').read_text())
                self.assertTrue(catalog[key])
                self.assertTrue(catalog[row['link_label']['data-i18n']])

    def test_shared_wallet_typography_and_desktop_mobile_flow(self):
        css = (ROOT/'app/assets/manager-header.css').read_text()
        title = re.search(r'\.managerHeadingRow \.managerPageTitle\s*\{([^}]+)',css)[1]
        for rule in ('font-family: inherit','font-size: 2.1rem','font-weight: 700','line-height: 1.1','letter-spacing: normal'):
            self.assertIn(rule,title)
        row = re.search(r'\.managerDescriptionRow\s*\{([^}]+)',css)[1]
        for rule in ('display: flex','align-items: center','flex-wrap: wrap','font-weight: 400','line-height: 1.5'):
            self.assertIn(rule,row)
        button = re.search(r'\.managerDescriptionRow \.managerHeaderShortcut\s*\{([^}]+)',css)[1]
        for rule in ('margin-inline-start: auto','font-weight: 550','width: auto','flex: 0 0 auto'):
            self.assertIn(rule,button)
        self.assertRegex(css,r'@media \(max-width: 560px\)[\s\S]*font-size: 1.7rem')
        self.assertNotIn('grid-column',css)
        for text in ('color:', 'background:', 'filter:', 'width:'):
            # The logo has no declarations in this shared header stylesheet.
            self.assertNotRegex(css,r'(?:\.managerBrand|\.managerHeadingRow\s+img)[^{]*\{[^}]*'+text)

    def test_private_backups_are_excluded_from_all_docker_build_contexts(self):
        for name in ('.dockerignore','app/.dockerignore'):
            lines=(ROOT/name).read_text().splitlines()
            self.assertIn('backups/',lines)
        self.assertIn('backups/',(ROOT/'.gitignore').read_text().splitlines())

    def test_reviewed_tools_icons_use_the_central_asset_in_buttons_and_headings(self):
        for page, count in (('admin', 3), ('public', 2)):
            html = (ROOT/f'app/frontend/{page}/index.html').read_text()
            icons = re.findall(r'<span class="lightningToolsIcon" aria-hidden="true">(.*?)</span>', html, re.S)
            self.assertEqual(len(icons), count)
            for icon in icons:
                self.assertEqual(icon, '<img src="/assets/icons/lightning-tools.svg?v=2" alt="">')
            self.assertEqual(html.count('<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24"'), 0)
        css = (ROOT/'app/assets/manager-header.css').read_text()
        button = re.search(r'\.lightningToolsShortcut \.lightningToolsIcon\s*\{([^}]+)',css)[1]
        heading = re.search(r'\.sharedToolsHeading \.lightningToolsIcon\s*\{([^}]+)',css)[1]
        for rule in ('width: 26px', 'height: 26px', 'flex: 0 0 26px'):
            self.assertIn(rule, button)
        for rule in ('width: 28px', 'height: 28px', 'flex: 0 0 28px'):
            self.assertIn(rule, heading)
        self.assertRegex(css, r'\.lightningToolsShortcut\s*\{[^}]*gap: 8px')
        self.assertRegex(css, r'#walletToolsTitle,\s*#managerToolsTitle\s*\{[^}]*gap: 10px')

    def test_wallet_histories_are_first_in_the_same_tools_grid(self):
        class Tree(HTMLParser):
            def __init__(self):
                super().__init__(); self.stack=[]; self.by_id={}; self.nodes=[]
            def handle_starttag(self, tag, attrs):
                node={'tag':tag,'attrs':dict(attrs),'parent':self.stack[-1] if self.stack else None}
                self.nodes.append(node)
                if 'id' in node['attrs']:
                    self.by_id[node['attrs']['id']]=node
                if tag not in {'img','link','meta','input','hr','br','source','path','circle','rect'}:
                    self.stack.append(node)
            def handle_endtag(self, tag):
                for index in range(len(self.stack)-1,-1,-1):
                    if self.stack[index]['tag']==tag:
                        del self.stack[index:];break
        page=Tree();page.feed((ROOT/'app/frontend/admin/index.html').read_text())
        heading=page.by_id['walletToolsTitle']
        area=heading['parent']
        self.assertEqual(area['attrs']['class'],'walletToolsArea')
        self.assertEqual(area['attrs']['aria-labelledby'],'walletToolsTitle')
        grid=page.by_id['txHistorySection']['parent']
        self.assertIs(grid['parent'],area)
        self.assertEqual(grid['attrs']['class'],'managerTools')
        cards=[node['attrs'].get('id') for node in page.nodes if node['parent'] is grid]
        self.assertEqual(cards[:3],['txHistorySection','onchainActivitySection','walletTools'])
        self.assertLess(page.nodes.index(heading),page.nodes.index(grid))
        css=(ROOT/'app/assets/shared-tool-cards.css').read_text()
        self.assertRegex(css,r'\.managerTools\s*\{[^}]*display: grid;[^}]*gap: 10px;')
