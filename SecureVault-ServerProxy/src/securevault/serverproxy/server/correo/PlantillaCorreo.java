package securevault.serverproxy.server.correo;

import securevault.serverproxy.server.modelos.OperacionCodigoVerificacion;

final class PlantillaCorreo {

    private PlantillaCorreo() {
    }

    static String asunto(OperacionCodigoVerificacion operacion) {
        return "SecureVault: código de verificación para " + accion(operacion);
    }

    static String cuerpo(OperacionCodigoVerificacion operacion, char[] codigo) {
        StringBuilder texto = new StringBuilder();
        texto.append("Hola,\n\n");
        texto.append("Recibimos una solicitud para ").append(accion(operacion)).append(".\n\n");
        texto.append("Tu código de verificación es: ").append(codigo).append("\n\n");
        texto.append("Vence en ").append(ServicioCorreo.VIGENCIA_MINUTOS)
                .append(" minutos y solo puede usarse una vez.\n");
        texto.append("Si no fuiste tú, ignora este mensaje y no compartas el código.\n\n");
        texto.append("SecureVault\n");
        return texto.toString();
    }

    private static String accion(OperacionCodigoVerificacion operacion) {
        switch (operacion) {
            case APROBAR_ORDEN:
                return "aprobar una orden";
            case RECHAZAR_ORDEN:
                return "rechazar una orden";
            case INICIO_SESION:
            default:
                return "iniciar sesión";
        }
    }
}
