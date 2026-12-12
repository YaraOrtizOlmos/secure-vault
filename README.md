# SecureVault

## Descripción del proyecto

SecureVault es un sistema de gestión y autorización de órdenes financieras desarrollado como proyecto final de la experiencia educativa Aspectos de Seguridad para el Desarrollo de Software.

El sistema permite registrar, evaluar y auditar órdenes financieras mediante mecanismos de seguridad que protegen la confidencialidad, integridad, disponibilidad, autenticidad y no repudio de la información.

Su desarrollo considera los principios de Security by Design, Zero Trust, menor privilegio y segregación de funciones.

## Funcionalidades

### Solicitante (Operador)

- Inicio de sesión mediante autenticación multifactor (MFA).
- Registro de órdenes financieras.
- Carga de documentos de respaldo.
- Firma digital de órdenes mediante RSA.
- Consulta de solicitudes propias y su estado.
- Consulta y descarga de documentos asociados.

### Autorizador (Supervisor)

- Consulta de órdenes pendientes.
- Verificación de integridad y autenticidad de las órdenes.
- Aprobación o rechazo de solicitudes.
- Autenticación multifactor para confirmar decisiones.
- Firma digital de las evaluaciones realizadas.

### Auditor

- Consulta de la bitácora de seguridad.
- Ejecución de auditorías criptográficas.
- Verificación de hashes y firmas digitales.
- Detección de alteraciones en órdenes y documentos.
- Identificación de registros cuya integridad se encuentra comprometida.

## Arquitectura

SecureVault se encuentra dividido en cuatro componentes:

| Componente | Responsabilidad |
|---|---|
| Cliente | Interfaz gráfica, interacción con el usuario y generación de firmas digitales. |
| Proxy | Intermediario de comunicación, protección del servidor central y control de solicitudes. |
| Servidor central | Autenticación, autorización, lógica de negocio y operaciones criptográficas. |
| Base de datos | Almacenamiento de información, documentos y registros de seguridad. |

La comunicación sigue el flujo:

```text
Cliente JavaFX
      |
      | TCP - Cifrado híbrido RSA + AES-GCM
      |
 Reverse Proxy
      |
      | TCP - TLS 1.2 + PSK/HMAC-SHA256
      |
Servidor central
      |
      | JDBC
      |
    MySQL
```

El cliente no tiene acceso directo al servidor central ni a la base de datos.

## Mecanismos de seguridad

| Mecanismo | Implementación |
|---|---|
| Protección de contraseñas | PBKDF2-HMAC-SHA256, salt aleatorio y 600,000 iteraciones. |
| Autenticación multifactor | Códigos temporales enviados mediante correo electrónico. |
| Gestión de sesiones | JWT con HS256, expiración y revocación de tokens. |
| Cifrado cliente-proxy | RSA-2048 con OAEP y AES-128-GCM. |
| Cifrado proxy-servidor | TLS 1.2. |
| Autenticación proxy-servidor | PSK y HMAC-SHA256. |
| Cifrado en reposo | AES-128-GCM. |
| Firmas digitales | SHA256withRSA. |
| Verificación de integridad | SHA-256. |
| Control de acceso | Autorización basada en roles y principio de menor privilegio. |
| Protección contra DoS | Rate limiting, límites de tamaño de tramas y tiempos de espera. |
| Protección de credenciales en memoria | Read-Once Objects y limpieza de arreglos de datos sensibles. |
| Protección frente a SQL Injection | Consultas parametrizadas mediante PreparedStatement. |
| Trazabilidad | Bitácora de operaciones y registro de eventos de seguridad. |

## Tecnologías utilizadas

- Java JDK 8u202.
- JavaFX.
- Apache NetBeans.
- Apache Ant.
- MySQL 8.0.
- JDBC.
- Gson.
- JavaMail.
- Java Cryptography Architecture (JCA).
- TCP Sockets y TLS.

## Requisitos previos

Para configurar y ejecutar el sistema se requiere:

- JDK 8u202 con soporte para JavaFX.
- Apache NetBeans o un entorno compatible con proyectos Ant.
- MySQL 8.0.
- Una cuenta de correo electrónico con acceso SMTP para el envío de códigos MFA.
- Material criptográfico correspondiente a cada componente.
- Conectividad de red entre los equipos, en caso de utilizar una configuración distribuida.

## Instalación y configuración

### 1. Obtener el proyecto

Clonar el repositorio:

```bash
git clone https://github.com/YaraOrtizOlmos/secure-vault.git
cd secure-vault
```

Abrir los proyectos correspondientes al cliente y al servidor/proxy en NetBeans.

### 2. Configurar la base de datos

Ejecutar los scripts SQL correspondientes a SecureVault para preparar:

- El esquema de la base de datos.
- Las tablas y restricciones.
- Los roles y usuarios de la aplicación.
- Las cuentas de MySQL y sus permisos específicos.
- Las configuraciones de mantenimiento de registros.

El servidor utiliza cuentas de MySQL diferenciadas según las operaciones de autenticación, solicitud, autorización y auditoría, aplicando el principio de menor privilegio.

La base de datos debe permanecer accesible únicamente desde el servidor central.

### 3. Preparar los archivos de configuración

Crear el directorio `securevault-config` fuera del repositorio, dentro del directorio personal del usuario.

La estructura general de configuración es la siguiente:

```text
securevault-config/
├── cliente/
│   ├── cliente.properties
│   └── llaves/
│       ├── proxy_public.der
│       └── [llaves privadas de usuarios autorizados]
│
├── proxy/
│   ├── proxy.properties
│   ├── llaves/
│   │   ├── proxy_private.der
│   │   └── certificados_confiables.p12
│   └── logs/
│
└── servidor/
    ├── servidor.properties
    ├── database.properties
    ├── correo.properties
    └── llaves/
        ├── identidad_servidor.p12
        └── certificado_servidor.cer
```

Cada componente debe disponer únicamente de los archivos necesarios para su funcionamiento.

| Archivo | Propósito |
|---|---|
| `cliente.properties` | Configuración de conexión del cliente al proxy. |
| `proxy.properties` | Configuración del proxy, conexión al servidor, límites de comunicación y rutas criptográficas. |
| `servidor.properties` | Configuración de escucha del servidor central y parámetros de seguridad. |
| `database.properties` | Configuración de las conexiones a MySQL. |
| `correo.properties` | Configuración del servicio SMTP para el envío de códigos MFA. |

Los archivos que contienen credenciales o configuraciones particulares de cada instalación no deben incluirse en el repositorio.

### 4. Preparar el material criptográfico

Generar y configurar los siguientes elementos:

- Par de llaves RSA de 2048 bits del proxy.
- Pares de llaves RSA de los usuarios que realizan firmas digitales.
- Almacén de identidad PKCS#12 del servidor.
- Certificado público del servidor.
- Almacén de confianza PKCS#12 del proxy.
- Llave compartida PSK.
- Llave para la firma de JWT.
- Llave AES para el cifrado de información en reposo.

Las llaves públicas de los usuarios deben corresponder con las llaves privadas utilizadas para firmar las operaciones y encontrarse registradas en la base de datos.

El procedimiento detallado de generación se encuentra en el documento **Generación de Llaves y Manejo de Variables de Entorno**, incluido en la documentación del proyecto.

### 5. Configurar las variables de entorno

SecureVault utiliza variables de entorno para evitar almacenar secretos directamente en el código fuente.

| Variable de entorno | Componente | Propósito |
|---|---|---|
| `SECUREVAULT_PSK` | Proxy y servidor | Llave compartida de 32 bytes codificada en Base64. |
| `SECUREVAULT_TLS_IDENTIDAD_PASSWORD` | Servidor | Contraseña del almacén de identidad TLS. |
| `SECUREVAULT_TLS_CONFIANZA_PASSWORD` | Proxy | Contraseña del almacén de confianza TLS. |
| `SECUREVAULT_JWT_SECRET` | Servidor | Llave de 32 bytes codificada en Base64 para JWT. |
| `SECUREVAULT_DATA_KEY` | Servidor | Llave AES de 16 bytes codificada en Base64. |
| `SECUREVAULT_SMTP_USER` | Servidor | Cuenta de correo utilizada para enviar códigos MFA. |
| `SECUREVAULT_SMTP_PASSWORD` | Servidor | Credencial de autenticación SMTP. |

En Windows, las variables pueden establecerse mediante PowerShell:

```powershell
[Environment]::SetEnvironmentVariable(
    "NOMBRE_VARIABLE",
    "VALOR_CORRESPONDIENTE",
    "User"
)
```

Después de configurar las variables, reiniciar NetBeans o la terminal desde la cual se ejecutará el sistema.

**Consideraciones importantes:**

- La PSK debe ser la misma en el proxy y el servidor.
- Las contraseñas TLS deben corresponder a sus respectivos almacenes.
- La llave de cifrado en reposo debe conservarse para poder recuperar la información previamente almacenada.
- Cambiar la llave JWT invalida los tokens emitidos anteriormente.
- Los valores reales de las variables no deben publicarse ni incluirse en el repositorio.

### 6. Configurar la comunicación

Los puertos utilizados por defecto son:

| Componente | Puerto TCP |
|---|---:|
| Proxy | 5000 |
| Servidor central | 5005 |

Para una ejecución local, utilizar la dirección `127.0.0.1` en las configuraciones correspondientes.

Para una ejecución distribuida:

1. Configurar en el cliente la dirección IP y el puerto del proxy.
2. Configurar en el proxy la dirección IP y el puerto del servidor central.
3. Configurar la dirección de escucha del servidor central.
4. Verificar que el identificador de acceso PSK coincida en el proxy y el servidor.
5. Verificar que el certificado TLS incluya la dirección IP o el nombre del servidor en su Subject Alternative Name (SAN).
6. Configurar las reglas de firewall para permitir únicamente las conexiones autorizadas.

MySQL debe mantenerse en la máquina del servidor central, sin exponer su puerto a los clientes.

### 7. Compilar y ejecutar

Realizar un **Clean and Build** de los proyectos desde NetBeans.

Iniciar los componentes en el siguiente orden:

1. Servicio MySQL.
2. Servidor central (`Server`).
3. Reverse proxy (`Proxy`).
4. Aplicación cliente JavaFX.

Una vez iniciados los componentes, acceder al sistema con un usuario previamente registrado y completar la autenticación multifactor.

## Mantenimiento de la base de datos

El sistema contempla un procedimiento de mantenimiento periódico mediante el Event Scheduler de MySQL.

Este procedimiento permite archivar eventos de seguridad antiguos y eliminar registros de códigos MFA y tokens revocados que han expirado.

Los registros de la bitácora de operaciones se conservan para mantener la trazabilidad y permitir las auditorías criptográficas.

## Consideraciones de seguridad

Por motivos de seguridad, el repositorio no incluye:

- Llaves privadas RSA.
- Secretos JWT.
- Llaves compartidas PSK.
- Llaves de cifrado en reposo.
- Contraseñas de almacenes criptográficos.
- Credenciales de MySQL y SMTP.
- Tokens de acceso.
- Archivos de configuración con información confidencial.

Estos elementos deben generarse o configurarse de manera independiente en cada instalación, según las necesidades de los componentes.


## Documentación

Para consultar el procedimiento de generación de material
criptográfico, configuración de variables de entorno y ejecución
del sistema en un entorno distribuido, consultar Documentación Generación de Llaves y Manejo de Variables de Entorno.