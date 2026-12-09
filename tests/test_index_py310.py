"""Ubuntu 22.04 ships Python 3.10, whose sqlite3 has no serialize()/deserialize(). The index must still save and load."""
import sqlite3
from vmos import index


class Old310(sqlite3.Connection):
    @property
    def serialize(self):
        raise AttributeError("serialize")

    @property
    def deserialize(self):
        raise AttributeError("deserialize")


def test_index_roundtrip_without_serialize(tmp_path, monkeypatch):
    real = sqlite3.connect
    monkeypatch.setattr(index.sqlite3, "connect",
                        lambda *a, **k: real(*a, **k, factory=Old310) if a and a[0] == ":memory:" else real(*a, **k))
    key, p = b"k" * 32, tmp_path / "i.bin"
    i = index.Index(p, key)
    assert not hasattr(i.db, "serialize")
    i.kv_set("a", "b")
    i.x("INSERT INTO fts VALUES('v','/x','hello world')")
    i.save()
    j = index.Index(p, key)
    assert j.kv_get("a") == "b"
    assert j.q("SELECT path FROM fts WHERE fts MATCH 'hello'") == [{"path": "/x"}]
