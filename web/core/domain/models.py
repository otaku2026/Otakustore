from dataclasses import dataclass


@dataclass
class ProductView:
    id: int
    name: str
    description: str
    price: float
    stock: int
    image_url: str
    category_name: str
