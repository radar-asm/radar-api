# Retiro del tenant `mssp_auditor`

Esta etapa elimina el comportamiento MSSP del runtime y normaliza los tenants existentes a `company_internal`. No elimina el tipo legacy del esquema PostgreSQL ni el almacenamiento de tokens de verificación.

## Modelo de tenant y migración de datos

- `src/types.ts`: el único tipo admitido por el runtime es `company_internal`.
- `src/users/controller.ts`: el alta ya no requiere un tipo de tenant; si el cliente envía `tenantType`, solo acepta `company_internal`.
- `src/users/service.ts`: el registro crea siempre el tenant self-hosted.
- `src/users/repository.ts` y `src/tenants/repository.ts`: los parsers solo aceptan `company_internal`.
- `infra/migration.ts`: cada inicialización ejecuta una conversión idempotente de los registros `mssp_auditor` existentes a `company_internal`.
- `infra/schema.ts`: se conserva el CHECK que acepta ambos valores legacy. No se elimina ni se modifica la columna `tenants.tenant_type`.
- `middlewares/permision.ts`: el contexto de autorización deja de depender del claim `tenant_type` y lo ignora al resolver permisos. `UserService.login` conserva el claim `tenant_type` en el JWT firmado para mantener compatibilidad con `SessionClaimsSchema` del frontend; su valor procede del tenant persistido y en este runtime es `company_internal`.
- `src/seed.ts`: deja de crear tenants MSSP y sus memberships cross-tenant.

La migración cambia únicamente `tenants.tenant_type`. Conserva los IDs de tenant, usuarios, organizaciones, memberships, scans y sus relaciones. El test de integración crea filas legacy y verifica que el usuario y el rol de membresía permanezcan asociados después de ejecutar el migrador.

## Aislamiento de organizaciones

- `PostgresTenantRepository.getUserOrganizations` consulta siempre por `user_id` y `tenant_id`.
- `PostgresUserRepository.getUserSessionData` construye `associatedDomains` únicamente con memberships del tenant del usuario.
- Se elimina la excepción que permitía a un tenant `mssp_auditor` consultar memberships pertenecientes a otros tenants.
- Se conserva `external_auditor` como rol de membresía de una organización. No es el tipo de tenant retirado.

## Verificación de organizaciones y tokens legacy

### Acceso HTTP

- `GET /api/org/token` permanece declarado en el router como ruta deshabilitada: devuelve 404 incluso sin autenticación y no invoca el controller.
- Se conserva el código legacy del controller y del service que consulta y genera tokens. No queda expuesto por una ruta HTTP.
- `organizations.verification_token` permanece en PostgreSQL y en los tipos/repositorios.
- La ruta de validación ya no tiene un gate por tipo de tenant.

### Flujo activo

- `POST /api/org` usa `findOrCreate`, que ahora crea organizaciones mediante `createUnverifiedOrg` sin generar `verification_token`.
- `POST /api/org/validation` tampoco depende del endpoint de tokens: normaliza el dominio, obtiene o crea la organización y llama a `validateOwnership`.
- `claimOwnership` no lee ni compara un token DNS/HTTP. Si todavía no existe un `internal_owner`, el primer miembro autorizado que reclama pasa a ser owner; una vez que existe, solo ese mismo usuario y tenant pueden repetir el reclamo.
- El router mantiene el acceso necesario para el primer reclamo, incluyendo usuarios con rol `viewer`. No se restringe a owners preexistentes porque eso impediría inicializar la propiedad de una organización nueva.

La generación de tokens, los métodos legacy y la columna quedan aislados para una posible limpieza posterior. Las organizaciones creadas por el flujo actual quedan con `verification_token = NULL`; las filas antiguas y sus tokens no se borran.

## Contrato HTTP cubierto

Los tests usan ocho fixtures: cuatro tenants legacy `mssp_auditor` y cuatro `company_internal`, cada grupo con `internal_owner`, `external_auditor`, `viewer` y `banned`. Los fixtures legacy se insertan antes de volver a ejecutar el migrador.

- `GET /api/org/token`: 404 para todos los fixtures; además, una petición sin JWT devuelve 404. La ruta está declarada pero deshabilitada.
- `POST /api/org/validation` con dominio inválido: 400 para los usuarios activos con acceso a la aplicación; 401 para `banned`.
- Un test HTTP exitoso valida el reclamo inicial desde una membresía `viewer`: devuelve 200, marca la organización como verificada, promueve la membresía a `internal_owner` y confirma que `verification_token` permanece en `NULL`.
- La matriz conserva las verificaciones de roles para members, CVE inventory, user, scans y delta.
- La prueba de migración comprueba que los tenants legacy pasan a `company_internal` y que usuarios y memberships mantienen sus IDs y roles.
- La creación normal de una organización comprueba que no se genera un token y que la organización queda inicialmente sin verificar.
- El POST de scan usa un body inválido y comprueba que no se inserta ningún scan.

No se ejecutan escaneos ni se generan PDFs.

## Elementos protegidos

- La columna `tenants.tenant_type` y el CHECK de PostgreSQL, incluido el valor legacy `mssp_auditor`.
- La columna `organizations.verification_token` y los métodos legacy de token.
- Los roles `internal_owner`, `external_auditor`, `viewer` y `banned`.
- El reclamo inicial de ownership y la regla de un único owner por organización.
- El aislamiento por `tenant_id` en membership, sesiones y acceso a scans.
- Las invitaciones y el retiro del modo demo, que son cambios separados.

## Evidencia CI

GitHub Actions run 610: **success**. PostgreSQL inicializó correctamente; 232 tests pasaron, 0 fallaron, en 47 archivos. ESLint y Prettier pasaron. El JWT conserva `tenant_type` para el contrato de sesión frontend. No se ejecutaron escaneos ni se generaron PDFs.
