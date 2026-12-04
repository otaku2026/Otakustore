def update_inventory(db, product_id, quantity, restore=False):
    operator = "+" if restore else "-"
    db.execute(
        f"UPDATE products SET stock=stock{operator}? WHERE id=?",
        (quantity, product_id),
    )
