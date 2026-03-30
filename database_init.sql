CREATE DATABASE IF NOT EXISTS Artico_BDD
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_general_ci;

USE Artico_BDD;

-- Tabla de usuarios
CREATE TABLE IF NOT EXISTS usuarios (
  idusuario INT UNSIGNED NOT NULL AUTO_INCREMENT,
  id INT UNSIGNED NULL UNIQUE,
  nombre VARCHAR(120) NOT NULL,
  correo VARCHAR(180) NOT NULL,
  contrasena VARCHAR(255) NOT NULL,
  palabra_seguridad VARCHAR(120) NOT NULL,
  telefono VARCHAR(30) NOT NULL,
  role ENUM('admin', 'usuario') NOT NULL DEFAULT 'usuario',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (idusuario),
  UNIQUE KEY uq_usuarios_correo (correo)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Tabla de libros
CREATE TABLE IF NOT EXISTS libro (
  idlibro INT UNSIGNED NOT NULL AUTO_INCREMENT,
  id INT UNSIGNED NULL UNIQUE,
  titulo VARCHAR(220) NOT NULL,
  autor VARCHAR(180) NOT NULL,
  codigo VARCHAR(80) NOT NULL,
  genero VARCHAR(120) NOT NULL,
  referencia VARCHAR(120) NOT NULL,
  cant_paginas INT UNSIGNED NOT NULL,
  fecha_publicacion DATE NOT NULL,
  stock INT UNSIGNED NOT NULL DEFAULT 0,
  portada VARCHAR(255) DEFAULT NULL,
  fecha_agregado TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (idlibro),
  UNIQUE KEY uq_libro_codigo (codigo),
  KEY idx_libro_titulo (titulo)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Tabla de prestamos
CREATE TABLE IF NOT EXISTS prestamos (
  idprestamo INT UNSIGNED NOT NULL AUTO_INCREMENT,
  idlibro INT UNSIGNED NOT NULL,
  idusuario INT UNSIGNED NOT NULL,
  cantidad INT UNSIGNED NOT NULL,
  fecha_prestamo DATE NOT NULL,
  fecha_devolucion DATE NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (idprestamo),
  KEY idx_prestamos_usuario (idusuario),
  KEY idx_prestamos_libro (idlibro),
  CONSTRAINT fk_prestamos_libro
    FOREIGN KEY (idlibro) REFERENCES libro(idlibro)
    ON UPDATE CASCADE ON DELETE RESTRICT,
  CONSTRAINT fk_prestamos_usuario
    FOREIGN KEY (idusuario) REFERENCES usuarios(idusuario)
    ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Tabla de contacto
CREATE TABLE IF NOT EXISTS contacto (
  idcontacto INT UNSIGNED NOT NULL AUTO_INCREMENT,
  nombre VARCHAR(120) NOT NULL,
  correo VARCHAR(180) NOT NULL,
  telefono VARCHAR(30) NOT NULL,
  asunto VARCHAR(200) NOT NULL,
  mensaje TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (idcontacto)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Tabla de sesiones (express-mysql-session)
CREATE TABLE IF NOT EXISTS sessions (
  session_id VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  expires INT UNSIGNED NOT NULL,
  data MEDIUMTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL,
  PRIMARY KEY (session_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Tokens de recuperación de contraseña
CREATE TABLE IF NOT EXISTS password_reset_tokens (
  idtoken INT UNSIGNED NOT NULL AUTO_INCREMENT,
  idusuario INT UNSIGNED NOT NULL,
  token VARCHAR(255) NOT NULL,
  expira_en DATETIME NOT NULL,
  usado TINYINT(1) DEFAULT 0,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (idtoken),
  UNIQUE KEY uq_reset_token (token),
  KEY idx_reset_token (token),
  KEY idx_reset_usuario (idusuario),
  CONSTRAINT fk_reset_usuario
    FOREIGN KEY (idusuario) REFERENCES usuarios(idusuario)
    ON UPDATE CASCADE ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Compatibilidad con consultas legacy que usan columna "id"
DROP TRIGGER IF EXISTS trg_usuarios_set_id;
DROP TRIGGER IF EXISTS trg_libro_set_id;

DELIMITER $$

CREATE TRIGGER trg_usuarios_set_id
AFTER INSERT ON usuarios
FOR EACH ROW
BEGIN
  UPDATE usuarios
  SET id = NEW.idusuario
  WHERE idusuario = NEW.idusuario AND id IS NULL;
END $$

CREATE TRIGGER trg_libro_set_id
AFTER INSERT ON libro
FOR EACH ROW
BEGIN
  UPDATE libro
  SET id = NEW.idlibro
  WHERE idlibro = NEW.idlibro AND id IS NULL;
END $$

DELIMITER ;
