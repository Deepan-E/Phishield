"""Tests for graph correlation and offline evaluation; no external API calls."""
from pathlib import Path
import csv
import pytest
from services import graph_service as graph
from services import evaluation_service as ev


def node(i, indicators, fingerprint=None, score=45):
    return dict(id=i, fingerprint=fingerprint or str(i), subject=f'Test {i}',
                risk_score=score, risk_level='Medium', created_at='2026-12-09',
                indicators=indicators)


def test_transitive_graph():
    a = ('origin_domain','sender.example')
    b = ('link_host','portal.example')
    c = ('attachment_hash','a'*64)
    groups = graph.build_graph([node(1,[a,b]),node(2,[a,b,c]),node(3,[b,c]),node(4,[b])])
    assert len(groups)==1
    assert {n['id'] for n in groups[0]['members']}=={1,2,3}
    assert {(e['a'],e['b']) for e in groups[0]['edges']}=={(1,2),(2,3)}
    assert len(graph.layout_graph(groups[0])['nodes'])==3


def test_single_signal_and_same_domain_not_enough():
    assert graph.build_graph([node(1,[('link_host','portal.example')]),node(2,[('link_host','portal.example')])])==[]
    same=[('origin_domain','portal.example'),('link_host','portal.example')]
    assert graph.build_graph([node(1,same),node(2,same)])==[]


def test_duplicates_and_low_risk_excluded():
    indicators=[('origin_domain','a.example'),('link_host','b.example')]
    assert graph.build_graph([node(1,indicators,'same'),node(2,indicators,'same'),node(3,indicators,score=10)])==[]


def test_graph_layout_bounded():
    indicators=[('origin_domain','a.example'),('link_host','b.example')]
    g=graph.build_graph([node(i,indicators) for i in range(1,21)])[0]
    layout=graph.layout_graph(g)
    assert len(g['members'])==20 and len(layout['nodes'])==12 and layout['truncated']
    assert len(layout['lines'])==66


def test_load_records_parameterized_and_hash_metadata(monkeypatch):
    from contextlib import contextmanager
    calls=[]
    class Cursor:
        def execute(self,query,params): calls.append((query,params))
        def fetchall(self):
            return [[node(2,[]),node(1,[],'2')],
                    [dict(investigation_id=2,indicator_type='link_host',indicator_value='portal.example')],
                    [dict(investigation_id=2,reason='file: 12 bytes; signature PDF; SHA-256 '+'a'*64),
                     dict(investigation_id=2,reason='file: SHA-256 '+'b'*64)]][len(calls)-1]
    @contextmanager
    def transaction(): yield Cursor()
    monkeypatch.setattr(graph,'transaction',transaction)
    rows,truncated,scanned=graph.load_graph_records()
    assert scanned==2 and not truncated and len(rows)==1
    assert rows[0]['indicators']==[('link_host','portal.example'),('attachment_hash','a'*64)]
    assert calls[1][1]==(2,) and calls[2][1]==('Attachment',2)
    assert 'portal.example' not in calls[1][0]


def test_metrics_and_offline_evaluation():
    cases=[dict(id=str(i),scenario='test',label=label,email=str(score)) for i,(label,score) in enumerate([
        ('phishing',30),('phishing',29),('legitimate',30),('legitimate',0)])]
    def analyze(raw,online):
        assert online is False
        return {'risk_score':int(raw)}
    data=ev.evaluate(cases,analyze)
    assert data['counts']==dict(tp=1,tn=1,fp=1,fn=1)
    assert all(v==50 for v in data['metrics'].values()) and len(data['errors'])==2


def test_zero_denominator():
    data=ev.evaluate([dict(id='a',scenario='test',label='phishing',email='x')],lambda *a,**k:{'risk_score':0})
    assert data['metrics']['Precision'] is None and data['metrics']['False-positive rate'] is None


def test_bundled_cases():
    cases=ev.read_cases()
    assert len(cases)==28
    assert sum(c['label']=='phishing' for c in cases)==14
    assert sum(c['label']=='legitimate' for c in cases)==14


def test_duplicate_dataset_rejected(tmp_path):
    path=tmp_path/'cases.csv'
    with path.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['id','label','scenario','email']);w.writeheader()
        w.writerows([dict(id='a',label='phishing',scenario='a',email='x'),dict(id='b',label='legitimate',scenario='b',email='x')])
    with pytest.raises(ValueError): ev.read_cases(path)


def test_actual_engine_benchmark():
    data=ev.evaluate(ev.read_cases())
    assert sum(data['counts'].values())==28
    assert len(data['results'])==28


def test_new_routes(monkeypatch):
    import app as web
    monkeypatch.setattr(web,'graph_overview',lambda group=None: {'groups': [], 'selected':None,'layout':None,'scanned':0,'unique':0,'truncated':False,'edge_count':0})
    monkeypatch.setitem(web.app.config,'TESTING',True)
    monkeypatch.setitem(web.app.config,'WTF_CSRF_ENABLED',False)
    client=web.app.test_client()
    assert client.get('/campaigns/graph').status_code==200
    assert client.get('/campaigns/graph?group=bad').status_code==400
    assert client.get('/campaigns/graph?group=1').status_code==404
    assert client.get('/evaluation').status_code==200
    assert b'Confusion matrix' in client.post('/evaluation').data
