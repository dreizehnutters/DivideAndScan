import json
import sys
import types
from pathlib import Path

# Provide a faithful JSON-backed TinyDB stub if tinydb is not installed in the test environment.
try:
	import tinydb  # noqa: F401
except ModuleNotFoundError:
	class _Doc(dict):
		def __init__(self, value, doc_id):
			super().__init__(value)
			self.doc_id = doc_id

	class _Table:
		def __init__(self, db, name):
			self._db = db
			self._name = name

		def _read_table(self):
			data = self._db._read_all()
			return data.setdefault(self._name, {})

		def _write_table(self, table_dict):
			data = self._db._read_all()
			data[self._name] = table_dict
			self._db._write_all(data)

		def all(self):
			tbl = self._read_table()
			return [_Doc(v, int(k)) for k, v in sorted(tbl.items(), key=lambda x: int(x[0]))]

		def truncate(self):
			self._write_table({})

		def insert(self, doc):
			tbl = self._read_table()
			next_id = max((int(k) for k in tbl.keys()), default=0) + 1
			tbl[str(next_id)] = dict(doc)
			self._write_table(tbl)
			return next_id

		def insert_multiple(self, docs):
			tbl = self._read_table()
			next_id = max((int(k) for k in tbl.keys()), default=0) + 1
			ids = []
			for d in docs:
				tbl[str(next_id)] = dict(d)
				ids.append(next_id)
				next_id += 1
			self._write_table(tbl)
			return ids

		def update(self, fields, doc_ids=None):
			tbl = self._read_table()
			for doc_id in (doc_ids or []):
				k = str(doc_id)
				if k in tbl:
					if callable(fields):
						fields(tbl[k])
					else:
						tbl[k].update(fields)
			self._write_table(tbl)

	class _TinyDB:
		def __init__(self, path, create_dirs=False):
			self._path = Path(path)
			if create_dirs:
				self._path.parent.mkdir(parents=True, exist_ok=True)
			if not self._path.exists():
				with open(self._path, 'w', encoding='utf-8') as fd:
					fd.write('{}')
			self._default = _Table(self, '_default')

		def _read_all(self):
			txt = self._path.read_text(encoding='utf-8')
			return json.loads(txt) if txt.strip() else {}

		def _write_all(self, data):
			self._path.write_text(json.dumps(data), encoding='utf-8')

		def table(self, name):
			return _Table(self, name)

		def all(self):
			return self._default.all()

		def truncate(self):
			return self._default.truncate()

		def insert(self, doc):
			return self._default.insert(doc)

		def insert_multiple(self, docs):
			return self._default.insert_multiple(docs)

		def update(self, fields, doc_ids=None):
			return self._default.update(fields, doc_ids=doc_ids)

	class _Query:
		pass

	tinydb_mod = types.ModuleType('tinydb')
	tinydb_mod.TinyDB = _TinyDB
	tinydb_mod.Query = _Query
	ops_mod = types.ModuleType('tinydb.operations')
	ops_mod.add = lambda field, val: (lambda doc: doc.__setitem__(field, doc.get(field, []) + val))
	sys.modules['tinydb'] = tinydb_mod
	sys.modules['tinydb.operations'] = ops_mod
