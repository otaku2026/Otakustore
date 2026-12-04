# API y rutas de OtakuStore

## Tienda

- `GET /`: portada y productos destacados.
- `GET /catalog`: catálogo con búsqueda, categoría y rango de precio.
- `GET /product/<id>`: detalle de producto.
- `POST /favorite/<id>`: agregar o quitar favorito.
- `GET /favorites`: favoritos de la sesión.
- `POST /cart/add/<id>`: agregar al carrito.
- `GET /cart`: contenido del carrito.
- `POST /cart/update`: actualizar cantidades.
- `GET|POST /checkout`: capturar datos, revisar y confirmar pedido de demostración.
- `GET|POST /account`: registro, inicio de sesión, actualizar perfil, direcciones y contraseña.
- `GET|POST /account/verify/<token>`: confirmar el correo antes de habilitar una cuenta.
- `GET /order/<id>/track`: seguimiento permitido al cliente asociado.

## Administración

- `GET|POST /admin/login`: inicio de sesión administrativo.
- `GET /admin/dashboard`: métricas y pedidos recientes.
- `GET /admin/products`: inventario, búsqueda y edición.
- `POST /admin/product`: crear o actualizar producto.
- `POST /admin/product/<id>/toggle`: activar u ocultar producto.
- `GET /admin/orders`: lista de pedidos.
- `POST /admin/order/<id>/status`: cambiar estado.
- `GET /admin/customers`: clientes registrados, cantidad de pedidos y total comprado.
- `GET /admin/customer/<id>`: datos del cliente y detalle de sus pedidos y artículos.
- `GET /admin/statistics`: ventas por categoría y productos destacados.
- `GET|POST /admin/settings`: configuración visible de la tienda.
- `GET /health`: estado de la aplicación.

El checkout no procesa pagos reales. Los pedidos confirmados descuentan unidades del
inventario; cancelar un pedido desde administración las devuelve. Los pedidos de
invitado no se asocian a cuentas por correo y su seguimiento se limita a la sesión
del navegador de compra. Las cuentas nuevas y los cambios de correo requieren
verificación por un enlace firmado que vence a las 24 horas. Los formularios de
escritura requieren token CSRF. El login administrativo permite 5 intentos por
minuto por IP y las solicitudes de cuenta 10 por minuto; producción requiere Redis
para compartir estos límites entre procesos.

## Despliegue y configuración

Las variables se leen de `.env` (las variables del sistema tienen precedencia).
Usa `.env.example` como plantilla, nunca guardes credenciales en Git. En producción
son obligatorios `APP_ENV=production`, `SECRET_KEY`, credenciales administrativas,
`ALLOWED_HOSTS`, SMTP con TLS y `RATELIMIT_STORAGE_URI` apuntando a Redis.

`wsgi.py` inicializa el esquema y exporta `app` para Waitress. El ejemplo de
`deploy/Caddyfile.example` sitúa Caddy como único proxy confiable para emitir y
renovar HTTPS. Mantén Waitress en localhost y Redis privado; no publiques sus
puertos. Las operaciones administrativas archivan productos y cancelan pedidos,
preservando el historial relacionado.
