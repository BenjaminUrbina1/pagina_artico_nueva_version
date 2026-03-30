const bcrypt = require('bcrypt');

// Script utilitario (ejecutar manualmente):
// genera un INSERT SQL con contraseña hasheada para crear un admin inicial.

function escapeSql(value) {
    return String(value).replace(/'/g, "''");
}

function printUsage() {
    console.log('Uso:');
    console.log('  node crear_admin.js "Nombre" "correo@dominio.com" "ContrasenaFuerte" "PalabraSeguridad" "Telefono"');
    console.log('Ejemplo:');
    console.log('  node crear_admin.js "Admin Principal" "admin@miapp.com" "MiClaveSegura2026" "MiPalabraSegura2026" "3001234567"');
}

const [nombre, correo, contrasena, palabra_seguridad, telefono] = process.argv.slice(2);

if (!nombre || !correo || !contrasena || !palabra_seguridad || !telefono) {
    console.error('Faltan argumentos obligatorios.');
    printUsage();
    process.exit(1);
}

if (contrasena.length < 12) {
    console.error('La contrasena debe tener al menos 12 caracteres.');
    process.exit(1);
}

bcrypt.hash(contrasena, 10, (err, hash) => {
    if (err) {
        console.error('Error al hashear:', err);
        process.exit(1);
    }

    console.log('\n=== INSERT PARA CREAR ADMINISTRADOR ===\n');
    console.log(
        `INSERT INTO usuarios (nombre, correo, contrasena, palabra_seguridad, telefono, role) VALUES ('${escapeSql(nombre)}', '${escapeSql(correo)}', '${escapeSql(hash)}', '${escapeSql(palabra_seguridad)}', '${escapeSql(telefono)}', 'admin');\n`
    );

    console.log('=== DATOS DEL ADMINISTRADOR ===');
    console.log(`Correo: ${correo}`);
    console.log('Contrasena: [la que ingresaste al ejecutar el comando]');
    console.log(`Palabra de seguridad: ${palabra_seguridad}\n`);
});
