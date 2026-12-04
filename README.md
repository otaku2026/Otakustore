# OtakuStore

Tienda web Flask/SQLite inspirada en el prototipo de Figma. Incluye catálogo con
imágenes locales, filtros, favoritos, carrito, checkout de demostración, seguimiento
de pedidos y administración de productos, pedidos, clientes e inventario. No utiliza Docker.

## Requisitos
- Python 3.10 o posterior
- Conexión a internet para instalar dependencias y, si están habilitadas, cargar imágenes o fuentes externas

## Ejecutar en Windows (PowerShell)
Abre PowerShell en la carpeta del proyecto y ejecuta:

```powershell
py --version
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python app.py
```

Abre `http://127.0.0.1:5000`. Edita `.env` para fijar las credenciales de desarrollo.
Si `ADMIN_PASSWORD` está vacío, la terminal muestra una contraseña aleatoria
temporal para el panel. Sin SMTP configurado, la terminal muestra el enlace local
de verificación al crear una cuenta. `.env` contiene secretos y está excluido de Git;
no pongas contraseñas reales en `.env.example`.

```powershell
notepad .env
```

El servidor de desarrollo escucha solo en `127.0.0.1`, no activa el depurador y
permanece activo mientras esa terminal esté abierta; para detenerlo, pulsa `Ctrl+C`.

En Windows CMD, activa el entorno con `.venv\Scripts\activate.bat`. En macOS/Linux,
crea y activa el entorno con `python3 -m venv .venv` y `source .venv/bin/activate`;
después instala dependencias y ejecuta `python app.py`.

## Administración
- URL: `http://127.0.0.1:5000/admin/login`
- En desarrollo, el correo inicial es `admin@otakustore.local`; la contraseña se genera aleatoriamente al iniciar y se muestra en la terminal.
- Para definir credenciales propias, configura `ADMIN_EMAIL` y `ADMIN_PASSWORD` en `.env`.
- Los clientes nuevos deben verificar su correo antes de iniciar sesión. Configura SMTP para enviar los enlaces fuera del entorno local.

## Despliegue de producción (sin Docker)
El despliegue requiere un servidor Windows/Linux administrado, un dominio apuntando
al servidor, Redis privado para límites compartidos entre procesos, y Caddy para
HTTPS automático. No expongas directamente Waitress, Flask ni Redis a Internet.

1. Instala las dependencias de Python y Redis; instala Caddy y configura DNS para el dominio.
2. Copia `.env.example` a `.env` y configura al menos:
   - `APP_ENV=production`
   - `SECRET_KEY`: aleatoria y de al menos 32 caracteres
   - `ADMIN_EMAIL` y `ADMIN_PASSWORD` (mínimo 12 caracteres)
   - `ALLOWED_HOSTS=tienda.ejemplo.com` (solo nombres de host, separados por comas)
   - `RATELIMIT_STORAGE_URI=redis://...` o `rediss://...`, con Redis accesible solo desde el servidor
   - `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` y `SMTP_USE_TLS=true`

   Genera una clave localmente con `py -c "import secrets; print(secrets.token_urlsafe(48))"`
   y copia el resultado a `SECRET_KEY` en `.env`; no la compartas ni la guardes en Git.
3. Inicia la aplicación WSGI en una dirección local:

   ```powershell
   .\.venv\Scripts\waitress-serve.exe --listen=127.0.0.1:8080 wsgi:app
   ```

4. Copia `deploy/Caddyfile.example` a la configuración de Caddy, reemplaza
   `example.com` por el dominio real y recarga Caddy. Caddy debe ser el único
   proxy de confianza delante de Waitress; permite el tráfico público solo por
   los puertos 80/443 y no publiques 8080, 5000 ni Redis.
5. Comprueba el certificado HTTPS, el inicio de sesión, el correo de verificación
   y `/health`. Mantén copias de seguridad de `instance/otakustore.db`.

La app rechaza el arranque en producción si faltan el dominio permitido, Redis
compartido, SMTP con TLS, la clave de sesión o las credenciales administrativas.
La configuración de proxy confía en exactamente un proxy inverso; no la uses
detrás de una cadena distinta sin revisar `ProxyFix`.

## Base de datos
SQLite se crea automáticamente en `instance/otakustore.db`. El esquema actual se mantiene en `api/db/init.sql`. Tablas: categories, products, customers, customer_addresses, orders, order_items y settings.

## Funciones implementadas
- Catálogo, búsqueda y filtro por categoría
- Carrito de compra y actualización de cantidades
- Checkout en dos pasos y confirmación de pedido de demostración
- Descuento de existencias al confirmar pedido
- Cuenta de cliente, favoritos, direcciones y cambio de contraseña
- Seguimiento privado del estado del pedido
- Panel de administración protegido por credenciales de demostración
- Crear/editar productos, filtrar y actualizar pedidos, y consultar clientes con su historial detallado de compras
- Datos de ejemplo incluidos automáticamente

## Límites importantes
- No hay pagos reales, integración de envío ni recuperación de contraseña.
- Las compras de invitado no se vinculan a una cuenta existente por correo; el seguimiento queda asociado al navegador donde se hizo la compra.
- Los formularios de escritura requieren token CSRF. Las sesiones usan cookies `HttpOnly` y `SameSite=Lax`; en producción también `Secure`.
- Los intentos de inicio de sesión administrativo se limitan a 5 por minuto por IP; las acciones de cuenta, a 10 por minuto. En producción los contadores se comparten mediante Redis.
- Los enlaces de verificación de cuenta vencen a las 24 horas. Cambiar el correo invalida la sesión y exige volver a verificarlo.
- Las operaciones administrativas conservan el historial: los productos se archivan y los pedidos se cancelan en lugar de borrarlos físicamente.
- Antes de publicar, configura el proveedor SMTP, Redis, DNS y Caddy según los pasos anteriores y realiza una prueba de despliegue en el servidor objetivo.
- Las imágenes del catálogo se sirven desde `web/core/static/img/`; verifica sus licencias antes de redistribuirlas.
- La moneda de demostración está expresada en dólares; confirmar si el profesor requiere otra convención.

## Pruebas sugeridas
1. Abrir catálogo y buscar “manga”.
2. Filtrar por categoría.
3. Agregar un producto al carrito y cambiar cantidad.
4. Confirmar pedido con nombre y correo de prueba.
5. Verificar en administración que aparece el pedido y que bajó el inventario.
6. Cambiar el estado del pedido.
7. Crear un producto y comprobar que aparece en el catálogo.
8. Intentar añadir más unidades que las disponibles.

Ejecuta la suite de regresión desde la raíz del proyecto:

```powershell
py -m unittest discover -s tests -v
```

## Estructura
- `app.py`: composición de la aplicación Flask
- `api/db/init.sql`: esquema SQL e inicialización de SQLite
- `api/src/domain/`: entidades y contratos de repositorio
- `api/src/usecases/`: casos de uso independientes
- `api/src/infra/`: conexión SQLite y repositorios
- `api/src/presentation/`: capa preparada para controladores y rutas
- `web/core/templates/`: plantillas HTML
- `web/core/static/`: CSS, fuentes externas e interfaz
- `web/core/domain/`, `infra/`, `services/`: modelo y servicios web
- `instance/otakustore.db`: base de datos creada al ejecutar
- `docs/api.md`: documentación de rutas
- `.env.example`: nombres de variables sin secretos reales
- `wsgi.py`: entrada de producción para Waitress
- `deploy/Caddyfile.example`: proxy HTTPS de referencia
