def add_to_cart(cart, product_id, stock):
    product_id = str(product_id)
    quantity = int(cart.get(product_id, 0))
    if quantity >= stock:
        return False
    cart[product_id] = quantity + 1
    return True
