package securevault.serverproxy.comunicacion;

public enum Operacion {
    PING,
    VALIDAR_CREDENCIALES,
    VERIFICAR_CODIGO_MFA,
    REENVIAR_CODIGO_MFA,
    CERRAR_SESION
}