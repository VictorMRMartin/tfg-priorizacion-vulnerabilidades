# Priorización de vulnerabilidades

[![CI](https://github.com/VictorMRMartin/tfg-priorizacion-vulnerabilidades/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/VictorMRMartin/tfg-priorizacion-vulnerabilidades/actions/workflows/ci.yml)

TFG (ESI-UCLM): importa NVD, EPSS y CISA KEV, relaciona las CVE con los activos de un escenario y compara
estrategias de priorización (S1–S4).

## Estructura

| Carpeta | Contenido |
|---|---|
| `backend/` | Spring Boot 4.2, Java 25, Maven (`mvnw`), JPA/Hibernate, Flyway, PostgreSQL |
| `scenarios/` | Plantillas de sector, `versions/*.csv` (fechas de versiones, se suben) y escenarios generados |
| `data/` | Descargas de NVD, EPSS y KEV y salidas de la prueba. No se sube |
| `infra/` | `docker-compose.yml` con PostgreSQL |
| `frontend/` | Angular 22: una página con los activos y los datos de las fuentes de sus CVE |
| `docs/` | Visión (`vision/`), requisitos (`specs/`), arquitectura (`architecture/`) y diagramas PlantUML (`diagramas/`) |

Paquetes de `backend/src/main/java/es/uclm/tfg/priorizacion`:

- `scenario/`: escenario, activos, MAGERIT, criticidad. `scenario/generator/`: el generador de escenarios (S0-3).
- `vulnerability/`: CVE, EPSS, KEV y hallazgos (entidades y repositorios).
- `sources/nvd`, `sources/epss`, `sources/kev`: lectura de cada fuente.
- `evaluation/`: prueba de concepto de las fuentes (S0-4).
- `cli/`: los comandos `generate` y `poc`.
- `web/`: la API REST de solo lectura que usa el frontend.

## Ramas y commits

Una rama por sprint. `main` solo tiene sprints cerrados. Cada sprint se trabaja en su rama `sprint/N`, que
sale de `main` al empezar el sprint y se une a `main` al terminarlo, con un merge `--no-ff` que marca el cierre y
la etiqueta `sprint-N`. Cada commit empieza por el identificador de la historia o tarea que avanza (por
ejemplo `S1-3 Catálogo de hardware`).

Al cerrar un sprint (aquí el 1):

```
git switch main
git merge --no-ff sprint/1 -m "Cierre del sprint 1"
git tag -a sprint-1 -m "Cierre del sprint 1"
git switch -c sprint/2
```

## Base de datos

PostgreSQL 17 en `localhost:5432`, base `priorizacion`, usuario `priorizacion`, contraseña `priorizacion`
(se cambian con `DB_URL`, `DB_USER` y `DB_PASSWORD`). Flyway crea las tablas al arrancar
(`backend/src/main/resources/db/migration`); Hibernate solo comprueba que las entidades coinciden (`validate`).

Con PostgreSQL instalado, desde `psql` como `postgres`:

```sql
create user priorizacion with password 'priorizacion';
create database priorizacion owner priorizacion;
```

Con Docker: `docker compose -f infra/docker-compose.yml up -d` (puerto 5433, para no chocar con un PostgreSQL
nativo en 5432) y `DB_URL=jdbc:postgresql://localhost:5433/priorizacion`.

## Ejecutar

Desde `backend/`:

```
.\mvnw.cmd spring-boot:run "-Dspring-boot.run.arguments=generate ../scenarios/sectores/pyme.json ../scenarios/pyme/escenario.json 42"
.\mvnw.cmd spring-boot:run "-Dspring-boot.run.arguments=generate ../scenarios/sectores/pyme.json ../scenarios/pyme-2025/escenario.json 42 2025-05-01"
.\mvnw.cmd spring-boot:run "-Dspring-boot.run.arguments=poc ../scenarios/pyme/escenario.json"
.\mvnw.cmd test
```

`generate <plantilla> <salida> [semilla] [T]` usa el catálogo `scenarios/catalogo-funciones.json`; sin T toma
la fecha de referencia de la plantilla. Con otra T, el código del escenario lleva el año (`pyme-2025`).

Sin argumentos arranca como servidor web en el puerto **8081** (el 8080 lo ocupa un servicio de Windows en el
PC de desarrollo; se cambia con `PORT`), con una API de solo lectura: `GET /api/assets` y `GET /api/findings`.
Clave de NVD opcional: variable `NVD_API_KEY` (sin clave funciona igual, con 6 s entre peticiones; con clave,
2 s). No se sube al repositorio: se crea con `setx NVD_API_KEY "<clave>"` y se abre una terminal nueva. Al
arrancar, el log dice si la ha encontrado.

`poc` deja en `data/`:

| Carpeta | Qué hay |
|---|---|
| `data/raw/nvd/` | Respuestas de la API de NVD, una por CPE y página |
| `data/epss/` | `epss_scores-<T>.csv.gz`, se descarga una vez |
| `data/kev/` | `known_exploited_vulnerabilities-<día de descarga>.json` |
| `data/out/<escenario>.csv` | Un hallazgo por fila: CVSS y su fuente, EPSS del día T, KEV en T y después de T |

y guarda en PostgreSQL el escenario, sus activos, las CVE, los hallazgos, el catálogo KEV y el EPSS de esas CVE.
Volver a ejecutar el mismo escenario lo sustituye.

## Frontend

Necesita Node.js y Angular CLI (`npm install -g @angular/cli`). Con el backend arrancado como servidor web,
desde `frontend/`:

```
npm install
npm start
```

y abrir http://localhost:4200. `npm start` reenvía `/api` al backend (`proxy.conf.json`).
