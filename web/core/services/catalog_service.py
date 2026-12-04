class CatalogService:
    def __init__(self, client):
        self.client = client

    def categories(self):
        return self.client.query("SELECT * FROM categories ORDER BY name")

    def search(self, query="", category_id=None):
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
        return self.client.query(sql, parameters)
