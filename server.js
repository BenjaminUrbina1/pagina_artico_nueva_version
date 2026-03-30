require('dotenv').config();
const express = require('express');
const session = require('express-session');
const bodyParser = require('body-parser');
const fs = require('fs');
const path = require('path');
const multer = require('multer');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const app = express();
const PORT = process.env.PORT || 3000;
const bcrypt = require('bcrypt');
const mysql = require('mysql2/promise');
const MySQLStore = require('express-mysql-session')(session);
const { format } = require('@fast-csv/format');

// =============================
// Utilidades de seguridad/autorización
// =============================

// Elimina etiquetas HTML para prevenir XSS almacenado
// Nota: es una sanitización básica orientada a texto plano.
function sanitize(str) {
    if (typeof str !== 'string') return str;
    return str.replace(/<[^>]*>/g, '').trim();
}

// Middlewares de autorización
function requireAuth(req, res, next) {
    // Middleware reutilizable para rutas que exigen sesión iniciada.
    if (!req.session.userid) {
        return res.status(401).json({ mensaje: 'No autenticado' });
    }
    next();
}

function requireAdmin(req, res, next) {
    if (!req.session.userid || req.session.role !== 'admin') {
        return res.status(403).json({ mensaje: 'Acceso no autorizado' });
    }
    next();
}


// =============================
// Middlewares globales de parseo y seguridad HTTP
// =============================
app.use(bodyParser.urlencoded({ extended: true, limit: '10kb' }));
app.use(bodyParser.json({ limit: '10kb' }));

// Cabeceras de seguridad HTTP: anti-XSS, Clickjacking, MIME-sniffing, HSTS
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            // Política CSP principal: restringe recursos a orígenes confiables.
            defaultSrc: ["'self'"],
            styleSrc: ["'self'", 'https://fonts.googleapis.com', "'unsafe-inline'"],
            fontSrc: ["'self'", 'https://fonts.gstatic.com'],
            scriptSrc: ["'self'", "'unsafe-inline'"],
            // Habilitado temporalmente para compatibilidad con atributos onclick heredados.
            scriptSrcAttr: ["'unsafe-inline'"],
            imgSrc: ["'self'", 'data:', 'blob:'],
            connectSrc: ["'self'"],
            frameSrc: ["'none'"],
            objectSrc: ["'none'"],
            baseUri: ["'self'"],
            formAction: ["'self'"],
        }
    },
    crossOriginEmbedderPolicy: false,
}));

// Rate limiting general para /api/ (anti-DoS)
const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 200,
    standardHeaders: true,
    legacyHeaders: false,
    message: { mensaje: 'Demasiadas solicitudes, intenta de nuevo en 15 minutos.' }
});

// Rate limiting estricto para autenticación (anti fuerza bruta)
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, message: 'Demasiados intentos. Espera 15 minutos.' }
});

app.use('/api/', apiLimiter);
app.use(express.static('public'));

// =============================
// Carga de archivos (portadas de libros)
// =============================
// Configuración de multer para subir imágenes
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, 'public/images/');
    },
    filename: (req, file, cb) => {
        // Sanitizar nombre para prevenir directory traversal
        const safeName = path.basename(file.originalname).replace(/[^a-zA-Z0-9.\-_]/g, '_');
        const uniqueName = Date.now() + '-' + safeName;
        cb(null, uniqueName);
    }
});

const upload = multer({ 
    storage: storage,
    fileFilter: (req, file, cb) => {
        const allowedTypes = /jpeg|jpg|png|gif/;
        const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
        const mimetype = allowedTypes.test(file.mimetype);
        if (mimetype && extname) {
            return cb(null, true);
        } else {
            cb(new Error('Solo se permiten imágenes (jpeg, jpg, png, gif)'));
        }
    }
});

// =============================
// Infraestructura: base de datos y sesiones
// =============================
// Conexión a base de datos.
const db = mysql.createPool({
    host:     process.env.DB_HOST,
    user:     process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME
});

// guardar sesiones en MySQL
const sessionStore = new MySQLStore({}, db);


app.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false, 
    saveUninitialized: false,
    store: sessionStore,
    cookie: {
        httpOnly: true,
        secure: false,
        sameSite: 'strict',
        maxAge: 1000 * 60 * 60 // 1 hora
    }
}));

// Nota: se mantiene compatibilidad con payloads JSON y formularios URL-encoded.
app.use(express.json()); // parse json
app.use(express.urlencoded({extended:true})); // parse form


// =============================
// Arranque de servidor
// =============================
// Inicio de servidor
app.listen(PORT, () => {
    console.log(`🚀 Servidor corriendo en http://localhost:${PORT}`);
});

// =============================
// API pública de libros
// =============================
// Obtener todos los libros
app.get('/api/libros', async (req, res) => {
    try {
        const [libros] = await db.query('SELECT * FROM libro ORDER BY fecha_agregado DESC');
        res.json(libros);
    } catch (error) {
        console.error('Error al obtener libros:', error);
        res.status(500).json({ mensaje: 'Error al obtener libros' });
    }
});

// Obtener un libro específico por ID
app.get('/api/libro/:id', async (req, res) => {
    try {
        const [libro] = await db.query('SELECT * FROM libro WHERE idlibro = ?', [req.params.id]);
        if (libro.length > 0) {
            res.json(libro[0]);
        } else {
            res.status(404).json({ mensaje: 'Libro no encontrado' });
        }
    } catch (error) {
        console.error('Error al obtener libro:', error);
        res.status(500).json({ mensaje: 'Error al obtener libro' });
    }
});

// =============================
// Autenticación y registro
// =============================
// LoginAdmin
app.post('/loginAdmin', loginLimiter, async (req, res) => {
    const { correo, contrasena, palabraseguridad } = req.body;

    const [rows] = await db.query('SELECT * FROM usuarios WHERE correo = ? LIMIT 1', [correo]);
    if (rows.length > 0) {
        const user = rows[0];

        const passwordMatch = await bcrypt.compare(contrasena, user.contrasena);
        const palabraMatch = palabraseguridad === user.palabra_seguridad;

        // Flujo legado: permite autenticación con contraseña o palabra de seguridad.
        if (passwordMatch || palabraMatch) {
            req.session.userid = user.idusuario;
            req.session.role = user.role;
            req.session.nombre = user.nombre;

            return res.status(200).json({ 
                success: true, 
                redirect: user.role === 'admin' ? "/menuadmin.html" : "/cuenta.html" 
            });
        } else {
            return res.status(401).json({ 
                success: false, 
                message: 'Contraseña o palabra de seguridad incorrecta' 
            });
        }
    } else {
        return res.status(404).json({ 
            success: false, 
            message: 'Usuario no encontrado' 
        });
    }
});

// LoginUsuario
app.post('/loginUsuario', loginLimiter, async (req, res) => {
    const { correo, contrasena } = req.body;
    const [rows] = await db.query('SELECT * FROM usuarios WHERE correo = ? LIMIT 1', [correo]);
    if (rows.length > 0) {
        const user = rows[0];
        if (await bcrypt.compare(contrasena, user.contrasena)) {
            req.session.userid = user.idusuario;
            req.session.role = user.role;
            req.session.nombre = user.nombre;

            return res.status(200).json({ success: true, redirect: user.role === 'admin' ? "/menuadmin.html" : "/cuenta.html" });
        } else {
            return res.status(401).json({ success: false, message: 'Contraseña incorrecta' });
        }
    } else {
        return res.status(404).json({ success: false, message: 'Usuario no encontrado' });
    }
});

// Registro

app.post('/registro', async (req, res) => {
    const { nombre, correo, contrasena, palabra, telefono } = req.body;

    if (!nombre || !correo || !contrasena || !palabra || !telefono) {
        return res.status(400).json({ success: false, message: 'Todos los campos son obligatorios' });
    }

    const nombreLimpio   = sanitize(nombre);
    const correoLimpio   = sanitize(correo);
    const palabraLimpia  = sanitize(palabra);
    const telefonoLimpio = sanitize(telefono);

    try {
        const [usuarios] = await db.query('SELECT * FROM usuarios WHERE correo = ?', [correoLimpio]);
        if (usuarios.length > 0) {
            return res.status(400).json({ success: false, message: 'Este correo ya está registrado' });
        }

        const hashed = await bcrypt.hash(contrasena, 10);
        // Endurecimiento: el rol siempre es 'usuario'; no se acepta elevación desde cliente.
        await db.query(
            'INSERT INTO usuarios (nombre, correo, contrasena, palabra_seguridad, telefono, role) VALUES (?, ?, ?, ?, ?, ?)',
            [nombreLimpio, correoLimpio, hashed, palabraLimpia, telefonoLimpio, 'usuario']
        );

        return res.status(200).json({ success: true });

    } catch (err) {
        console.error(err);
        return res.status(500).json({ success: false, message: 'Error del servidor' });
    }
});


// Cierre de sesión
app.post('/cerrar_sesion', (req, res) => {
    req.session.destroy(err => {
        if (err) {
            return res.status(500).json({ success: false, message: 'Error al cerrar sesión' });
        }
        res.clearCookie('connect.sid');
        res.json({ success: true });
    });
});


// =============================
// Gestión de catálogo (admin)
// =============================
// Guardar producto
app.post('/guardar_producto', requireAdmin, upload.single('portada'), async (req, res) => {
    const {
        titulo,
        autor,
        codigo,
        genero,
        referencia,
        cant_paginas,
        fecha_publicacion,
        stock
    } = req.body;

    if (!titulo || !autor || !codigo || !genero || !referencia || !cant_paginas || !fecha_publicacion || !stock) {
        return res.status(400).json({ mensaje: 'Faltan datos obligatorios' });
    }

    // Si no se sube portada, se guarda NULL y frontend usa imagen por defecto.
    const portada = req.file ? `/images/${req.file.filename}` : null;

    try {
        const sql = `
            INSERT INTO libro 
            (titulo, autor, codigo, genero, referencia, cant_paginas, fecha_publicacion, stock, portada)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `;

        await db.query(sql, [
            sanitize(titulo),
            sanitize(autor),
            sanitize(codigo),
            sanitize(genero),
            sanitize(referencia),
            parseInt(cant_paginas),
            fecha_publicacion,
            parseInt(stock),
            portada
        ]);

        res.json({ mensaje: 'Libro guardado con éxito', portada: portada });
    } catch (err) {
        console.error('❌ Error al insertar libro:', err);
        res.status(500).json({ mensaje: 'Error al guardar el libro' });
    }
});



// Endpoint legacy/compatibilidad para lectura de libro desde archivo JSON local.
// Se conserva para no romper vistas antiguas que todavía lo consumen.
// Obtener libro
app.get('/libro', (req, res) => {
    if (fs.existsSync('libro.json')) {
        const libro = JSON.parse(fs.readFileSync('libro.json'));
        res.json(libro);
    } else {
        res.json([]);
    }
});


// =============================
// Flujo principal de préstamo
// =============================
app.post("/comprar", async (req, res) => {
    const { nombre, cantidad, idlibro } = req.body;
  
    // Verificar que haya sesión activa con userid
    if (!req.session.userid) {
      return res.status(401).json({ mensaje: "Usuario no autenticado" });
    }
  
    try {
      let libro;
      
      // Buscar el libro por ID o por título
      if (idlibro) {
        const [libros] = await db.query("SELECT * FROM libro WHERE idlibro = ?", [idlibro]);
        if (libros.length === 0) {
          return res.status(404).json({ mensaje: "Libro no encontrado" });
        }
        libro = libros[0];
      } else if (nombre) {
        const [libros] = await db.query("SELECT * FROM libro WHERE titulo = ?", [nombre]);
        if (libros.length === 0) {
          return res.status(404).json({ mensaje: "Libro no encontrado" });
        }
        libro = libros[0];
      } else {
        return res.status(400).json({ mensaje: "Debe proporcionar el ID o nombre del libro" });
      }
  
      // Verificar stock
      if (libro.stock < cantidad) {
        return res.status(400).json({ mensaje: "Stock insuficiente" });
      }
  
    // Descontar stock antes de registrar préstamo para mantener consistencia de inventario.
      await db.query("UPDATE libro SET stock = stock - ? WHERE idlibro = ?", [cantidad, libro.idlibro]);
  
      // Fechas préstamo y devolución (15 días después)
      const fechaPrestamo = new Date();
      const fechaDevolucion = new Date();
      fechaDevolucion.setDate(fechaPrestamo.getDate() + 15);
  
      // Formatear fechas a yyyy-mm-dd para MySQL
      const formatDate = (date) => date.toISOString().split('T')[0];
  
      // Insertar en tabla prestamos
      await db.query(
        `INSERT INTO prestamos (idlibro, idusuario, cantidad, fecha_prestamo, fecha_devolucion)
         VALUES (?, ?, ?, ?, ?)`,
        [libro.idlibro, req.session.userid, cantidad, formatDate(fechaPrestamo), formatDate(fechaDevolucion)]
      );
  
      res.json({ mensaje: "Préstamo realizado y registrado con éxito" });
  
    } catch (error) {
      console.error("Error en /comprar:", error);
      res.status(500).json({ mensaje: "Error en el servidor" });
    }
  });
  



// =============================
// Contacto y estado de sesión
// =============================
// Mensaje de contacto
app.post('/contacto', async (req, res) => {
    const { nombre, correo, telefono, asunto, mensaje } = req.body;

    if (!nombre || !correo || !telefono || !asunto || !mensaje) {
        return res.status(400).json({ success: false, message: 'Todos los campos son obligatorios' });
    }

    try {

        await db.query(`
            INSERT INTO contacto (nombre, correo, telefono, asunto, mensaje)
            VALUES (?, ?, ?, ?, ?)
        `, [sanitize(nombre), sanitize(correo), sanitize(telefono), sanitize(asunto), sanitize(mensaje)]);

        res.status(200).json({ success: true, mensaje: 'Mensaje enviado correctamente' });
    } catch (error) {
        console.error('Error al guardar el mensaje:', error);
        res.status(500).json({ success: false, message: 'Error del servidor' });
    }
});


// Revisa la sesión activa.
app.get('/sesion-activa', (req, res) => {
    if (req.session.userid) {
        res.json({
            loggedIn: true,
            userid: req.session.userid,
            role: req.session.role
        });
    } else {
        res.json({ loggedIn: false });
    }
});


// Ruta auxiliar para consultar stock puntual de un libro.
// Ruta para obtener el stock por ID de producto
app.get('/producto-stock/:id', async (req, res) => {
    const id = req.params.id;
    console.log("Buscando stock para ID:", id);

    try {
     
        // Mantiene compatibilidad con estructura legacy que consulta por columna "id".
        const [rows] = await db.execute(
            'SELECT stock FROM libro WHERE id = ?',
            [id]
        );

        if (rows.length === 0) {
            return res.status(404).json({ error: 'Producto no encontrado' });
        }

        res.json({ stock: rows[0].stock });
    } catch (error) {
        console.error('Error en consulta a la DB:', error);
        res.status(500).json({ error: 'Error del servidor' });
    }
});


// Busca un libro exacto por título para páginas de detalle antiguas.
app.get("/api/libro-titulo", async (req, res) => {
    const titulo = req.query.titulo;
    if (!titulo) return res.status(400).json({ error: "Título requerido" });

    try {
        const [rows] = await db.query("SELECT * FROM libro WHERE titulo = ?", [titulo]);
        if (rows.length === 0) return res.status(404).json({ error: "Libro no encontrado" });
        res.json(rows[0]);
    } catch (err) {
        console.error("Error al buscar libro por título:", err);
        res.status(500).json({ error: "Error del servidor" });
    }
});


// =============================
// Administración de libros y usuarios (requiere admin)
// =============================
app.put('/api/libro/:id', requireAdmin, async (req, res) => {
    const { id } = req.params;
    const { titulo, autor, codigo, stock } = req.body;

    if (!titulo || !autor || !codigo || isNaN(stock)) {
        return res.status(400).json({ mensaje: 'Datos inválidos' });
    }

    try {
        await db.query(
            'UPDATE libro SET titulo = ?, autor = ?, codigo = ?, stock = ? WHERE idlibro = ?',
            [titulo, autor, codigo, stock, id]
        );
        res.json({ mensaje: 'Libro actualizado correctamente' });
    } catch (error) {
        console.error(error);
        res.status(500).json({ mensaje: 'Error del servidor al actualizar' });
    }
});


app.delete('/api/libro/:id', requireAdmin, async (req, res) => {
    const { id } = req.params;
    const connection = await db.getConnection();

    try {
        // Usar transacción para garantizar consistencia
        await connection.beginTransaction();
        
        // Primero eliminar los préstamos asociados al libro
        await connection.query('DELETE FROM prestamos WHERE idlibro = ?', [id]);
        // Luego eliminar el libro
        await connection.query('DELETE FROM libro WHERE idlibro = ?', [id]);
        
        // Confirmar transacción
        await connection.commit();
        res.json({ mensaje: 'Libro eliminado correctamente' });
    } catch (error) {
        // Revertir transacción en caso de error
        await connection.rollback();
        console.error(error);
        res.status(500).json({ mensaje: 'Error al eliminar libro' });
    } finally {
        connection.release();
    }
});

// Obtener lista de usuarios
app.get('/api/usuarios', requireAdmin, async (req, res) => {
    try {
        const [usuarios] = await db.query('SELECT idusuario AS id, nombre, correo, role FROM usuarios');
        res.json(usuarios);
    } catch (error) {
        console.error('Error al obtener usuarios:', error);
        res.status(500).json({ mensaje: 'Error del servidor' });
    }
});

// Cambiar rol de usuario
app.put('/api/usuarios/:id/rol', requireAdmin, async (req, res) => {
    const { id } = req.params;
    const { role } = req.body;

    if (!['admin', 'usuario'].includes(role)) {
        return res.status(400).json({ mensaje: 'Rol inválido' });
    }

    try {
        await db.query('UPDATE usuarios SET role = ? WHERE idusuario = ?', [role, id]);
        res.json({ mensaje: 'Rol actualizado correctamente' });
    } catch (error) {
        console.error('Error al actualizar rol:', error);
        res.status(500).json({ mensaje: 'Error del servidor' });
    }
});

// Eliminar usuario
app.delete('/api/usuarios/:id', async (req, res) => {
    const { id } = req.params;
    const connection = await db.getConnection();

    try {
        // Transacción: evita borrar usuario dejando préstamos huérfanos.
        await connection.beginTransaction();
        // Eliminar préstamos del usuario primero (FK constraint)
        await connection.query('DELETE FROM prestamos WHERE idusuario = ?', [id]);
        await connection.query('DELETE FROM usuarios WHERE idusuario = ?', [id]);
        await connection.commit();
        res.json({ mensaje: 'Usuario eliminado correctamente' });
    } catch (error) {
        await connection.rollback();
        console.error('Error al eliminar usuario:', error);
        res.status(500).json({ mensaje: 'Error del servidor' });
    } finally {
        connection.release();
    }
});

// =============================
// Reportes y filtros de préstamos
// =============================
// Obtener prestamos
app.get('/prestamos', requireAdmin, async (req, res) => {
    try {
        const [prestamos] = await db.query(`
            SELECT PR.idprestamo, L.titulo AS libro, U.nombre AS usuario, PR.cantidad, 
                   PR.fecha_prestamo, PR.fecha_devolucion
            FROM prestamos PR
            JOIN libro L ON PR.idlibro = L.idlibro
            JOIN usuarios U ON PR.idusuario = U.idusuario
            ORDER BY PR.fecha_prestamo DESC
        `);
        res.json(prestamos);
    } catch (error) {
        console.error('Error al obtener préstamos:', error);
        res.status(500).json({ mensaje: 'Error al obtener préstamos' });
    }
});

// Filtro prestamos
app.get('/prestamos/filtro', requireAdmin, async (req, res) => {
    const { fecha_inicio, fecha_fin, titulo } = req.query;
    let condiciones = [];
    let valores = [];

    if (fecha_inicio && fecha_fin) {
        condiciones.push('PR.fecha_prestamo BETWEEN ? AND ?');
        valores.push(fecha_inicio, fecha_fin);
    }

    if (titulo) {
        condiciones.push('L.titulo LIKE ?');
        valores.push(`%${titulo}%`);
    }

    // Se arma dinámicamente para soportar filtros opcionales combinables.
    const whereClause = condiciones.length ? 'WHERE ' + condiciones.join(' AND ') : '';

    try {
        const [prestamos] = await db.query(`
            SELECT PR.idprestamo, L.titulo AS libro, U.nombre AS usuario, PR.cantidad,
                   PR.fecha_prestamo, PR.fecha_devolucion
            FROM prestamos PR
            JOIN libro L ON PR.idlibro = L.idlibro
            JOIN usuarios U ON PR.idusuario = U.idusuario
            ${whereClause}
            ORDER BY PR.fecha_prestamo DESC
        `, valores);

        res.json(prestamos);
    } catch (error) {
        console.error('Error al filtrar préstamos:', error);
        res.status(500).json({ mensaje: 'Error al filtrar préstamos' });
    }
});

// Prestamos Excel
app.get('/prestamos/exportar', requireAdmin, async (req, res) => {
    try {
        const [prestamos] = await db.query(`
            SELECT PR.idprestamo, L.titulo AS libro, U.nombre AS usuario, PR.cantidad, 
                   PR.fecha_prestamo, PR.fecha_devolucion
            FROM prestamos PR
            JOIN libro L ON PR.idlibro = L.idlibro
            JOIN usuarios U ON PR.idusuario = U.idusuario
            ORDER BY PR.fecha_prestamo DESC
        `);

        res.setHeader('Content-disposition', 'attachment; filename=prestamos.csv');
        res.set('Content-Type', 'text/csv');

        const csvStream = format({ headers: true });
        csvStream.pipe(res);
        prestamos.forEach(row => csvStream.write(row));
        csvStream.end();
    } catch (error) {
        console.error('Error al exportar préstamos:', error);
        res.status(500).json({ mensaje: 'Error al exportar CSV' });
    }
});

// =============================
// Endpoints de cuenta del usuario
// =============================
//Filtrar préstamos usuario

app.get('/mis-prestamos', async (req, res) => {
    if (!req.session.userid) {
        return res.status(401).json({ mensaje: 'No autenticado' });
    }

    try {
        const [prestamos] = await db.query(`
            SELECT 
                P.idprestamo,
                L.titulo AS titulo,
                P.cantidad,
                P.fecha_prestamo,
                P.fecha_devolucion
            FROM prestamos P
            JOIN libro L ON P.idlibro = L.idlibro
            WHERE P.idusuario = ?
            ORDER BY P.fecha_prestamo DESC
        `, [req.session.userid]);

        res.json(prestamos);
    } catch (error) {
        console.error('Error al obtener préstamos del usuario:', error);
        res.status(500).json({ mensaje: 'Error del servidor' });
    }
});


// =============================
// Generación de comprobante PDF
// =============================
// Descargar pdf 

const PDFDocument = require('pdfkit');

app.get('/prestamo/:id/pdf', async (req, res) => {
    const { id } = req.params;

    if (!req.session.userid) {
        return res.status(401).json({ mensaje: 'No autorizado' });
    }

    try {
        const [rows] = await db.query(`
            SELECT P.idprestamo, L.titulo, L.autor, U.nombre AS usuario, P.cantidad, P.fecha_prestamo, P.fecha_devolucion
            FROM prestamos P
            JOIN libro L ON P.idlibro = L.idlibro
            JOIN usuarios U ON P.idusuario = U.idusuario
            WHERE P.idprestamo = ? AND P.idusuario = ?
        `, [id, req.session.userid]);

        if (rows.length === 0) {
            return res.status(404).json({ mensaje: 'Préstamo no encontrado o no autorizado' });
        }

        const prestamo = rows[0];

        // Validar si el préstamo ya venció
        const hoy = new Date();
        const devolucion = prestamo.fecha_devolucion ? new Date(prestamo.fecha_devolucion) : null;

        if (devolucion && devolucion < hoy) {
            return res.status(403).json({ mensaje: 'vencido' });
        }

        // Crear el PDF
        const doc = new PDFDocument();
        res.setHeader('Content-disposition', `inline; filename=prestamo_${id}.pdf`);
        res.setHeader('Content-type', 'application/pdf');
        doc.pipe(res);

        doc.fontSize(20).text('Comprobante de Préstamo', { align: 'center' });
        doc.moveDown();

        doc.fontSize(12).text(`ID de Préstamo: ${prestamo.idprestamo}`);
        doc.text(`Nombre del Usuario: ${prestamo.usuario}`);
        doc.text(`Título del Libro: ${prestamo.titulo}`);
        doc.text(`Autor: ${prestamo.autor}`);
        doc.text(`Cantidad: ${prestamo.cantidad}`);
        doc.text(`Fecha de Préstamo: ${new Date(prestamo.fecha_prestamo).toLocaleDateString()}`);
        doc.text(`Fecha de Devolución: ${devolucion ? devolucion.toLocaleDateString() : 'Pendiente'}`);

        doc.moveDown(2);
        doc.text('Gracias por utilizar Ártico.', { align: 'center' });
        doc.moveDown(40);
        doc.fontSize(20);
        doc.text(`${prestamo.titulo}`, {align: 'center'});
        // Bloque de relleno visual del comprobante (texto placeholder).
        doc.fontSize(12);
        doc.text('Lorem ipsum dolor sit amet, consectetur adipiscing elit. In commodo vitae felis cursus fringilla. Sed a massa ut dolor dignissim egestas. Nulla vel pharetra lorem. Donec fringilla aliquet risus eu dignissim. Quisque at lobortis nulla. Sed et magna imperdiet, euismod urna tincidunt, volutpat leo. Proin commodo turpis ligula, vitae interdum lorem hendrerit a. Morbi rutrum massa dolor, sed posuere leo lacinia finibus. Vestibulum ante ipsum primis in faucibus orci luctus et ultrices posuere cubilia curae; Suspendisse luctus enim non turpis fringilla dignissim. Integer volutpat vulputate felis, vitae luctus purus mollis quis. Vestibulum at sapien ac ipsum gravida varius in vitae dui. Mauris elementum eros nec nisi maximus mattis. Nullam risus purus, convallis non maximus et, consequat luctus libero. Ut et ipsum erat. Sed et porttitor erat. Cras varius nec tortor eu rhoncus. Vestibulum lobortis rutrum nunc, sed feugiat tortor egestas a. Aliquam eleifend leo ac tempor scelerisque. Donec iaculis hendrerit nisi sit amet ornare. Morbi aliquam vulputate quam, quis ullamcorper ipsum volutpat vitae. Nullam quis urna lacinia arcu eleifend molestie.');

        doc.end();
    } catch (error) {
        console.error('Error al generar PDF:', error);
        res.status(500).json({ mensaje: 'Error del servidor' });
    }
});

// =============================
// Búsqueda y listado de libros para frontend
// =============================
// Nota: esta ruta se repite arriba con ORDER BY; se conserva por compatibilidad.
app.get('/api/libros', async (req, res) => {
    try {
        const [rows] = await db.query('SELECT * FROM libro');
        res.json(rows);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'Error al obtener libros' });
    }
});

// Buscar libros por título, autor o género
app.get('/api/buscar', async (req, res) => {
    const { q } = req.query;
    
    if (!q || q.trim().length === 0) {
        return res.status(400).json({ error: 'Parámetro de búsqueda vacío' });
    }

    try {
        const termino = `%${q}%`;
        const [libros] = await db.query(`
            SELECT * FROM libro 
            WHERE titulo LIKE ? 
            OR autor LIKE ? 
            OR genero LIKE ?
            ORDER BY fecha_agregado DESC
        `, [termino, termino, termino]);
        
        res.json(libros);
    } catch (error) {
        console.error('Error al buscar libros:', error);
        res.status(500).json({ error: 'Error del servidor' });
    }
});


