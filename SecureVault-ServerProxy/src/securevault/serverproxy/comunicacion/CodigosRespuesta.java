package securevault.serverproxy.comunicacion;

/**
 * Contiene los códigos de respuesta del protocolo de comunicación
 * y los resultados internos de los servicios del servidor.
 */
public final class CodigosRespuesta {

    private CodigosRespuesta() {
    }

    // Comunicación y errores generales

    public static final String OK = "OK";
    public static final String SOLICITUD_INVALIDA = "SOLICITUD_INVALIDA";
    public static final String OPERACION_NO_SOPORTADA = "OPERACION_NO_SOPORTADA";
    public static final String ERROR_COMUNICACION = "ERROR_COMUNICACION";
    public static final String ERROR_INTERNO = "ERROR_INTERNO";

    // Autenticación y MFA

    public static final String MFA_REQUERIDO = "MFA_REQUERIDO";
    public static final String AUTENTICACION_EXITOSA = "AUTENTICACION_EXITOSA";
    public static final String CODIGO_REENVIADO = "CODIGO_REENVIADO";
    public static final String SESION_CERRADA = "SESION_CERRADA";
    public static final String CREDENCIALES_INVALIDAS = "CREDENCIALES_INVALIDAS";
    public static final String CODIGO_INVALIDO = "CODIGO_INVALIDO";
    public static final String CODIGO_EXPIRADO = "CODIGO_EXPIRADO";
    public static final String VERIFICACION_INVALIDA = "VERIFICACION_INVALIDA";
    public static final String LIMITE_INTENTOS_ALCANZADO = "LIMITE_INTENTOS_ALCANZADO";
    public static final String LIMITE_REENVIOS_ALCANZADO = "LIMITE_REENVIOS_ALCANZADO";
    public static final String REENVIO_NO_DISPONIBLE = "REENVIO_NO_DISPONIBLE";
    public static final String ERROR_ENVIO_CODIGO = "ERROR_ENVIO_CODIGO";

    // Sesión y autorización

    public static final String TOKEN_INVALIDO = "TOKEN_INVALIDO";
    public static final String TOKEN_EXPIRADO = "TOKEN_EXPIRADO";
    public static final String TOKEN_REVOCADO = "TOKEN_REVOCADO";
    public static final String ACCESO_DENEGADO = "ACCESO_DENEGADO";

    // Registro de órdenes financieras

    public static final String REGISTRO_PREPARADO = "REGISTRO_PREPARADO";
    public static final String ORDEN_REGISTRADA = "ORDEN_REGISTRADA";
    public static final String DATOS_ORDEN_INVALIDOS = "DATOS_ORDEN_INVALIDOS";
    public static final String REGISTRO_INVALIDO = "REGISTRO_INVALIDO";
    public static final String DOCUMENTO_INVALIDO = "DOCUMENTO_INVALIDO";
    public static final String FIRMA_INVALIDA = "FIRMA_INVALIDA";

    // Consulta de órdenes y documentos

    public static final String CONSULTA_EXITOSA = "CONSULTA_EXITOSA";
    public static final String ORDEN_NO_ENCONTRADA = "ORDEN_NO_ENCONTRADA";
    public static final String DOCUMENTO_NO_ENCONTRADO = "DOCUMENTO_NO_ENCONTRADO";

    // Evaluación de órdenes

    public static final String EVALUACION_PREPARADA = "EVALUACION_PREPARADA";
    public static final String ORDEN_APROBADA = "ORDEN_APROBADA";
    public static final String ORDEN_RECHAZADA = "ORDEN_RECHAZADA";
    public static final String ORDEN_NO_EVALUABLE = "ORDEN_NO_EVALUABLE";
    public static final String EVALUACION_INVALIDA = "EVALUACION_INVALIDA";

    // Auditoría e integridad

    public static final String AUDITORIA_COMPLETADA = "AUDITORIA_COMPLETADA";
    public static final String INTEGRIDAD_VERIFICADA = "INTEGRIDAD_VERIFICADA";
    public static final String ALTERACION_DETECTADA = "ALTERACION_DETECTADA";

    // Resultados internos del servidor

    public static final String CODIGO_VERIFICADO = "CODIGO_VERIFICADO";
    public static final String SERVICIO_NO_DISPONIBLE = "SERVICIO_NO_DISPONIBLE";
    public static final String AUTORIZADO = "AUTORIZADO";
}

