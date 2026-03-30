# Pagina Artico

Aplicacion web de prestamo de libros con Node.js, Express y MySQL/MariaDB.

## Requisitos

- Node.js 18+
- MySQL o MariaDB
- npm

## Instalacion rapida

1. Clonar el repositorio:

```bash
git clone <URL_DEL_REPO>
cd Pagina-artico--main
```

2. Instalar dependencias:

```bash
npm install
```

3. Configurar variables de entorno:

Crear `.env` a partir de `.env.example` y completar valores reales.

En Windows (PowerShell):

```powershell
Copy-Item .env.example .env
```

En Linux/macOS:

```bash
cp .env.example .env
```

Variables requeridas:

- `DB_HOST`
- `DB_USER`
- `DB_PASSWORD`
- `DB_NAME`
- `SESSION_SECRET`
- `PORT` (opcional, por defecto 3000)

4. Crear la base de datos y tablas (solo estructura):

- Ejecuta `database_init.sql` en phpMyAdmin, DBeaver o consola SQL.

5. Crear un administrador inicial (recomendado):

Genera un `INSERT` seguro con contraseña hasheada:

```bash
node crear_admin.js "Nombre Admin" "admin@dominio.com" "TuPasswordFuerte123" "TuPalabraSegura2026" "3001234567"
```

Luego ejecuta el `INSERT` generado en tu base de datos.

6. Iniciar la aplicacion:

```bash
npm start
```

7. Abrir en navegador:

- http://localhost:3000

## Archivo SQL del proyecto

- `database_init.sql`: esquema portable completo (tablas, llaves foraneas y triggers), sin datos reales.

## Nota de configuracion

`server.js` ya usa variables de entorno para la conexion a base de datos y la sesion.
Antes de iniciar, asegurate de tener `.env` correctamente configurado.
