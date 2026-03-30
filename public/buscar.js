// Buscador simple por Enter: redirige a la página de resultados con query string.
document.addEventListener('DOMContentLoaded', () => {
    const inputBusqueda = document.getElementById('busqueda');
    
    if (inputBusqueda) {
        inputBusqueda.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') {
                const termino = inputBusqueda.value.trim();
                if (termino) {
                    window.location.href = `/resultados-busqueda.html?q=${encodeURIComponent(termino)}`;
                }
            }
        });
    }
});
