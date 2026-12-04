import sqlite3


class OtakuStoreClient:
    def __init__(self, db_path):
        self.db_path = db_path

    def query(self, sql, parameters=()):
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        try:
            return connection.execute(sql, parameters).fetchall()
        finally:
            connection.close()
