# Escenario de ejemplo: pyme con tienda online

Generado con el comando `generate` del backend (desde `repo/backend`):

    .\mvnw.cmd spring-boot:run "-Dspring-boot.run.arguments=generate ../scenarios/sectores/pyme.json ../scenarios/pyme/escenario.json --spring.main.web-application-type=none"

- Entradas escritas a mano: `../catalogo-funciones.json` (candidatos por función) y `../sectores/pyme.json`
  (exposición y valoración MAGERIT de cada función, T, semilla 42 y retraso de parcheo de 12 meses).
- Lo único aleatorio es qué candidato se elige en cada función (`java.util.Random` con la semilla).
- Versión: la más alta con etiqueta Git publicada hasta T menos el retraso; fechas en `../versions/`.
- CPE: del diccionario de NVD (strongSwan 6.0.1 y Nagios 4.5.9 no están; se construye el nombre).
- Con T = 1-5-2025 (`... pyme.json ../scenarios/pyme-2025/escenario.json 42 2025-05-01`) sale `../pyme-2025/`.
- CVE, EPSS y KEV: `poc ../scenarios/pyme/escenario.json` (salida en `data/out/pyme.csv`).

Limitaciones: solo código abierto; la elección por función no tiene en cuenta compatibilidades
(PrestaShop necesita MySQL o MariaDB y ha salido PostgreSQL); las valoraciones son un borrador.
