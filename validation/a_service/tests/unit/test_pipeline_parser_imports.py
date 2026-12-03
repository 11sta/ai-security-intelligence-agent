"""Pure parsers work in a fresh process with app/shared and IO setup forbidden."""

import json
import subprocess
import sys


def test_neutral_parser_imports_and_calls_are_independent(tmp_path):
    code = """
import importlib.abc
import json
import socket
import sys
import sqlalchemy
import sqlalchemy.ext.asyncio
from uuid import UUID

def forbidden(*args, **kwargs):
    raise AssertionError('parser import/call attempted IO setup')

class NoApplication(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in {'app', 'shared'}:
            raise AssertionError('neutral parser depends on app/shared')
        return None

sys.meta_path.insert(0, NoApplication())
socket.create_connection = forbidden
socket.socket.connect = forbidden
sqlalchemy.create_engine = forbidden
sqlalchemy.ext.asyncio.create_async_engine = forbidden
sqlalchemy.MetaData.create_all = forbidden
sqlalchemy.MetaData.drop_all = forbidden

from pipeline.neutral.intel import CONTRACT_VERSION, ParsedIntelItem, RawIntelItem
from pipeline.neutral.documents import ParsedDocument
from pipeline.neutral.events import OutboxEventPayload
from pipeline.parsers.cve5 import parse_cve_bytes, CVE5ParseError, UnsupportedDataVersionError
from pipeline.parsers.nvd import parse_nvd_cve_bytes, parse_nvd_page
from pipeline.parsers.kev import parse_kev_bytes, KevParseError
from pipeline.parsers.arxiv import parse_arxiv_feed, ArxivFeedError
from pipeline.sources.errors import DataCollectorError, TransientCollectorError

sr = UUID('00000000-0000-0000-0000-000000000001')
cve = json.dumps({'dataVersion':'5.1', 'cveMetadata':{'cveId':'CVE-2026-12345'},
                  'containers':{'cna':{'title':'Synthetic title'}}}).encode()
item = parse_cve_bytes(cve, source_record_id=sr)
assert type(item) is ParsedIntelItem and item.title == 'Synthetic title'
assert item.summary is None and item.modified_at is None and item.contract_version == '1.0'
assert CONTRACT_VERSION == '1.0'
nvd = json.dumps({'cve':{'id':'CVE-2026-12345', 'descriptions':[
                  {'lang':'en', 'value':'Synthetic analysis'}]}}).encode()
analysis = parse_nvd_cve_bytes(nvd, sr)
assert type(analysis) is ParsedIntelItem and analysis.title is None
assert analysis.summary == 'Synthetic analysis' and analysis.modified_at is None
assert parse_nvd_page(b'{"vulnerabilities":[],"totalResults":0}').vulnerabilities == ()
kev = parse_kev_bytes(b'{"catalogVersion":"2026.10.10","vulnerabilities":[]}')
assert kev.entries == () and kev.meta.catalog_version == '2026.10.10'
atom = b'<feed xmlns="http://www.w3.org/2005/Atom" xmlns:o="http://a9.com/-/spec/opensearch/1.1/"><o:totalResults>0</o:totalResults><o:startIndex>0</o:startIndex></feed>'
assert parse_arxiv_feed(atom) == ()
for parse, error in [(lambda:parse_cve_bytes(b'bad',source_record_id=sr), CVE5ParseError),
                     (lambda:parse_cve_bytes(b'{"dataVersion":"6.0"}',source_record_id=sr), UnsupportedDataVersionError),
                     (lambda:parse_nvd_cve_bytes(b'bad',sr), DataCollectorError),
                     (lambda:parse_kev_bytes(b'bad'), KevParseError),
                     (lambda:parse_arxiv_feed(b'bad'), ArxivFeedError)]:
    try:
        parse()
    except error:
        pass
    else:
        raise AssertionError('original parser exception contract lost')
assert issubclass(ArxivFeedError, TransientCollectorError)
assert not issubclass(ArxivFeedError, DataCollectorError)
assert ParsedDocument.__module__ == 'pipeline.neutral.documents'
assert RawIntelItem.__module__ == 'pipeline.neutral.intel'
assert OutboxEventPayload.__module__ == 'pipeline.neutral.events'
assert not any(n.split('.')[0] in {'app','shared'} for n in sys.modules)
print(json.dumps({'independent':True, 'golden':True, 'errors':True}))
"""
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", code],
        cwd=tmp_path,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {"independent": True, "golden": True, "errors": True}
