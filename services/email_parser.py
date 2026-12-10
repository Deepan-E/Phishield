import re
from email import policy
from email.parser import Parser, BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

NON_VISIBLE = frozenset({'script', 'style', 'template', 'head'})
URL_PATTERN = re.compile(r'https?://[^\s<>"\']+', re.I)


class EmailHTML(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.text = []
        self.current = None
        self.hidden = []
        self.unlinked = []

    def handle_starttag(self, tag, attrs):
        if tag in NON_VISIBLE:
            self.hidden.append(tag)
        if self.hidden:
            return
        if tag == 'a':
            self.current = {'target': dict(attrs).get('href') or '', 'label': ''}
            self.links.append(self.current)

    def handle_endtag(self, tag):
        if self.hidden:
            if tag == self.hidden[-1]:
                self.hidden.pop()
            return
        if tag == 'a':
            self.current = None

    def handle_data(self, data):
        if self.hidden:
            return
        self.text.append(data)
        if self.current is not None:
            self.current['label'] += data
        else:
            self.unlinked.append(data)


def extract_urls(text):
    return [url.rstrip('.,;!)]') for url in URL_PATTERN.findall(text)]


def parse_email(raw_email):
    if isinstance(raw_email, bytes):
        message = BytesParser(policy=policy.default).parsebytes(raw_email.removeprefix(b'\xef\xbb\xbf'))
    else:
        message = Parser(policy=policy.default).parsestr(raw_email.lstrip('\ufeff'))
    plain = message.get_body(preferencelist=('plain',))
    html = message.get_body(preferencelist=('html',))
    plain_text = plain.get_content() if plain else ''
    html_text = html.get_content() if html else ''
    parsed = EmailHTML()
    if html_text:
        parsed.feed(html_text)
        parsed.close()
    visible = ' '.join(parsed.text)
    targets = [link['target'].strip() for link in parsed.links
               if link['target'].strip().lower().startswith(('http://', 'https://'))]
    urls = targets + extract_urls(plain_text) + extract_urls(' '.join(parsed.unlinked))
    return {
        'sender': parseaddr(str(message.get('From', '')))[1],
        'reply_to': parseaddr(str(message.get('Reply-To', '')))[1],
        'subject': str(message.get('Subject', '')),
        'body': plain_text or visible,
        'headers': [(key, str(value)) for key, value in message.items()],
        'urls': list(dict.fromkeys(urls)),
        'html_links': parsed.links,
        '_message': message,
    }
