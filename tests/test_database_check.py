import check_database as check


def sample():
    return [dict(tbl=t,col=c,idx='PRI' if t=='mailbox_imports' and c in ('mailbox_id','message_key') else '',
                 typ="enum('gmail','outlook','yahoo')" if c=='provider' else 'int',
                 extra='auto_increment',nullable='YES',defval=None) for t,cols in check.expected() for c in cols]


def test_consolidated():
    assert len(dict(check.expected())) == 9
    assert not check.problems(sample()+[dict(tbl='other',col='foo')])


def test_wrong_schema():
    rows = sample()
    for row in rows:
        if row['col']=='gmail_key':
            row['nullable']='NO'
    assert check.problems(rows)
    assert check.problems([])


def test_metadata_only():
    assert check.QUERY.startswith('SELECT ')
    assert 'information_schema.COLUMNS' in check.QUERY
