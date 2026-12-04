from dataclasses import dataclass


@dataclass
class Category:
    id: int
    name: str


@dataclass
class Product:
    id: int
    name: str
    description: str
    category_id: int
    price: float
    stock: int
    image_url: str
    active: bool = True


@dataclass
class Customer:
    id: int
    name: str
    email: str
    phone: str = ""


@dataclass
class Order:
    id: int
    customer_id: int
    created_at: str
    status: str
    total: float
