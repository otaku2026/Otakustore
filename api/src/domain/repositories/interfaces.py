from abc import ABC, abstractmethod


class ProductRepository(ABC):
    @abstractmethod
    def list_active(self, query="", category_id=None):
        raise NotImplementedError

    @abstractmethod
    def get_active(self, product_id):
        raise NotImplementedError


class OrderRepository(ABC):
    @abstractmethod
    def create(self, customer_id, total, items):
        raise NotImplementedError

    @abstractmethod
    def get(self, order_id):
        raise NotImplementedError
