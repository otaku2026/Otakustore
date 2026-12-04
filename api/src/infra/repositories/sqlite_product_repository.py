from api.src.domain.repositories.interfaces import ProductRepository


class SqliteProductRepository(ProductRepository):
    def __init__(self, db):
        self.db = db

    def list_active(self, query="", category_id=None):
        sql = """SELECT p.*, c.name AS category_name
                 FROM products p LEFT JOIN categories c ON c.id=p.category_id
                 WHERE p.active=1"""
        parameters = []
        if query:
            sql += " AND (p.name LIKE ? OR p.description LIKE ?)"
            parameters.extend([f"%{query}%", f"%{query}%"])
        if category_id:
            sql += " AND p.category_id=?"
            parameters.append(category_id)
        sql += " ORDER BY p.id DESC"
        return self.db.execute(sql, parameters).fetchall()

    def get_active(self, product_id):
        return self.db.execute(
            """SELECT p.*, c.name AS category_name FROM products p
               LEFT JOIN categories c ON c.id=p.category_id
               WHERE p.id=? AND p.active=1""",
            (product_id,),
        ).fetchone()
