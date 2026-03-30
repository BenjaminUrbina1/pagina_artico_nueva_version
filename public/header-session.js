// ============================================================
// Header dinámico + buscador global
// Este archivo se carga en la mayoría de páginas del frontend.
// ============================================================

// Ajusta links visibles del header según sesión/rol del usuario.

async function actualizarHeader() {
    try {
        const res = await fetch('/sesion-activa');
        const data = await res.json();

        const linkAdmin = document.getElementById('link-admin');
        const linkLogin = document.getElementById('link-login');
        const linkPerfil = document.getElementById('link-perfil');
        const linkCerrarSesion = document.getElementById('link-cerrar-sesion');

        if (data.loggedIn) {
            // Usuario logueado - ocultar Login y Admin, mostrar Perfil y Cerrar Sesión
            if (linkAdmin) linkAdmin.style.display = 'none';
            if (linkLogin) linkLogin.style.display = 'none';
            if (linkPerfil) linkPerfil.style.display = 'inline';
            if (linkCerrarSesion) linkCerrarSesion.style.display = 'inline';

            // Configurar enlace de perfil según el rol
            if (linkPerfil) {
                if (data.role === 'admin') {
                    linkPerfil.href = '/menuadmin.html';
                    linkPerfil.textContent = 'Panel Admin';
                } else {
                    linkPerfil.href = '/cuenta.html';
                    linkPerfil.textContent = 'Mi Cuenta';
                }
            }

            // Configurar cerrar sesión
            if (linkCerrarSesion) {
                linkCerrarSesion.addEventListener('click', async (e) => {
                    e.preventDefault();
                    const response = await fetch('/cerrar_sesion', { method: 'POST' });
                    const result = await response.json();
                    if (result.success) {
                        alert('Sesión cerrada exitosamente');
                        window.location.href = '/index.html';
                    }
                });
            }
        } else {
            // No hay sesión - mostrar Login y Admin
            if (linkAdmin) linkAdmin.style.display = 'inline';
            if (linkLogin) linkLogin.style.display = 'inline';
            if (linkPerfil) linkPerfil.style.display = 'none';
            if (linkCerrarSesion) linkCerrarSesion.style.display = 'none';
        }
    } catch (error) {
        console.error('Error al verificar sesión:', error);
    }
}

// Manejador de búsqueda de libros con dropdown
function initBuscador() {
    const inputBusqueda = document.getElementById('busqueda');
    if (!inputBusqueda) return;

    // Crear wrapper si no existe
    let wrapper = inputBusqueda.parentElement;
    if (wrapper.tagName !== 'DIV' || !wrapper.classList.contains('buscar-wrapper')) {
        const nuevoWrapper = document.createElement('div');
        nuevoWrapper.className = 'buscar-wrapper';
        inputBusqueda.parentNode.insertBefore(nuevoWrapper, inputBusqueda);
        nuevoWrapper.appendChild(inputBusqueda);
        wrapper = nuevoWrapper;
    }

    // Crear contenedor del dropdown
    let dropdown = wrapper.querySelector('.buscar-dropdown');
    if (!dropdown) {
        dropdown = document.createElement('div');
        dropdown.className = 'buscar-dropdown';
        wrapper.appendChild(dropdown);
    }

    // Buscar en vivo mientras el usuario escribe.
    // Muestra resultados en dropdown sin cambiar de página.
    inputBusqueda.addEventListener('input', async (e) => {
        const termino = e.target.value.trim();
        
        if (termino.length < 1) {
            dropdown.innerHTML = '';
            dropdown.style.display = 'none';
            return;
        }

        try {
            const response = await fetch(`/api/buscar?q=${encodeURIComponent(termino)}`);
            const libros = await response.json();
            
            if (libros.length === 0) {
                dropdown.innerHTML = '<div class="buscar-item">No se encontraron libros</div>';
            } else {
                dropdown.innerHTML = libros.map(libro => `
                    <div class="buscar-item" onclick="verDetalles(${libro.idlibro})">
                        <img class="buscar-portada" src="${libro.portada || '/images/libros.png'}" alt="Portada de ${libro.titulo}">
                        <div class="buscar-texto">
                            <strong>${libro.titulo}</strong>
                            <small>${libro.autor}</small>
                        </div>
                    </div>
                `).join('');
            }
            dropdown.style.display = 'block';
        } catch (error) {
            console.error('Error al buscar:', error);
            dropdown.innerHTML = '<div class="buscar-item">Error en la búsqueda</div>';
            dropdown.style.display = 'block';
        }
    });

    // Ocultar dropdown cuando se hace click fuera
    document.addEventListener('click', (e) => {
        if (e.target !== inputBusqueda && !wrapper.contains(e.target)) {
            dropdown.style.display = 'none';
        }
    });

    // Mostrar dropdown cuando el input tiene foco
    inputBusqueda.addEventListener('focus', () => {
        if (inputBusqueda.value.trim().length >= 1) {
            dropdown.style.display = 'block';
        }
    });
}

function verDetalles(idlibro) {
    // Redirige al detalle con el id en query string.
    window.location.href = `/detalle-libro.html?id=${idlibro}`;
}

// Inicialización segura: funciona tanto si el script carga antes o después del DOM.
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
        actualizarHeader();
        initBuscador();
    });
} else {
    actualizarHeader();
    initBuscador();
}
