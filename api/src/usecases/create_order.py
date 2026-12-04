def create_order(order_repository, customer_id, total, items):
    if not customer_id or total < 0:
        raise ValueError("Datos de pedido inválidos")
    return order_repository.create(customer_id, total, items)
