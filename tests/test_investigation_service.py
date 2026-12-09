from services import investigation_service as service


def test_search_uses_parameters(monkeypatch):
    search = "test' OR 1=1 --"
    def fake_fetch(query, params):
        assert search not in query
        assert query.count('%s') == 6
        assert params == (search, search, 'High', 'Pending', 26, 25)
        return []
    monkeypatch.setattr(service, 'fetch_all', fake_fetch)
    assert service.list_investigations(search, 'High', 'Pending', 2) == ([], False)


def test_history_pagination(monkeypatch):
    monkeypatch.setattr(service, 'fetch_all', lambda query, params: [{'id': i} for i in range(26)])
    rows, has_next = service.list_investigations()
    assert len(rows) == 25
    assert has_next is True
