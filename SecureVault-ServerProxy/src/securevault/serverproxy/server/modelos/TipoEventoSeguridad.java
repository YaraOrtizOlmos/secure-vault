package securevault.serverproxy.server.modelos;

public enum TipoEventoSeguridad {
    INICIO_SESION,
    CIERRE_SESION,
    CREDENCIALES_INVALIDAS,
    MFA_INVALIDO,
    MFA_VENCIDO,
    TOKEN_INVALIDO,
    FIRMA_INVALIDA,
    ACCESO_NO_AUTORIZADO,
    ALTERACION_DETECTADA
}