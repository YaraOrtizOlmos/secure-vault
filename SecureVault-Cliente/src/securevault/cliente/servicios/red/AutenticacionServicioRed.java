package securevault.cliente.servicios.red;

import com.google.gson.JsonObject;
import java.util.Arrays;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorServicioException;
import securevault.cliente.modelos.UsuarioDTO;
import securevault.cliente.servicios.IAutenticacionServicio;

public class AutenticacionServicioRed implements IAutenticacionServicio {

    private final ProtocoloServicio protocolo;

    public AutenticacionServicioRed() {
        this(new ClienteSocket()::enviarSolicitud);
    }

    AutenticacionServicioRed(ProtocoloServicio.Transporte transporte) {
        this.protocolo = new ProtocoloServicio(transporte);
    }

    @Override
    public String validarCredenciales(
            String usuario, char[] contrasenia)
            throws ErrorConexionException, ErrorServicioException {

        try {
            JsonObject datos = new JsonObject();
            datos.addProperty("nombreUsuario", usuario);
            datos.addProperty("contrasenia", new String(contrasenia));

            JsonObject respuesta = protocolo.solicitar(
                    Operacion.VALIDAR_CREDENCIALES,
                    null,
                    datos,
                    CodigosRespuesta.MFA_REQUERIDO);

            return obtenerCadena(respuesta, "idVerificacion");
        } finally {
            Arrays.fill(contrasenia, '\0');
        }
    }

    @Override
    public UsuarioDTO verificarCodigoMfa(
            String idVerificacion, char[] codigo)
            throws ErrorConexionException, ErrorServicioException {

        try {
            JsonObject datos = new JsonObject();
            datos.addProperty("idVerificacion", idVerificacion);
            datos.addProperty("codigo", new String(codigo));

            JsonObject datosUsuario = protocolo.solicitar(
                    Operacion.VERIFICAR_CODIGO_MFA,
                    null,
                    datos,
                    CodigosRespuesta.AUTENTICACION_EXITOSA);

            int idUsuario = ProtocoloServicio.id(datosUsuario, "idUsuario", false);

            String nombreCompleto = obtenerCadena(datosUsuario, "nombreCompleto");
            String nombreUsuario = obtenerCadena(datosUsuario, "nombreUsuario");
            String rol = obtenerCadena(datosUsuario, "rol");
            String tokenAcceso = obtenerCadena(datosUsuario, "tokenAcceso");

            // PRUEBA 3 (integridad del token). Desactivada: quitar las diagonales
            // solo para ejecutar la prueba en local y no subirla activa, porque
            // imprime el token de acceso en consola.
            // int ronda = 1; // 1 = token original, 2 = rol cambiado, 3 = firma cambiada
            // System.out.println("TOKEN ORIGINAL: " + tokenAcceso);
            // String[] p = tokenAcceso.split("\\.");
            // if (ronda == 2) {
            //     String claims = new String(java.util.Base64.getUrlDecoder().decode(p[1]),
            //             java.nio.charset.StandardCharsets.UTF_8)
            //             .replace("SOLICITANTE", "AUTORIZADOR");
            //     p[1] = java.util.Base64.getUrlEncoder().withoutPadding()
            //             .encodeToString(claims.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            // } else if (ronda == 3) {
            //     p[2] = (p[2].startsWith("A") ? "B" : "A") + p[2].substring(1);
            // }
            // if (ronda != 1) {
            //     tokenAcceso = p[0] + "." + p[1] + "." + p[2];
            //     System.out.println("TOKEN ALTERADO: " + tokenAcceso);
            // }

            if (!"SOLICITANTE".equals(rol)
                    && !"AUTORIZADOR".equals(rol)
                    && !"AUDITOR".equals(rol)) {

                throw new ErrorConexionException(
                        "El servidor devolvió un rol no reconocido.");
            }

            return new UsuarioDTO(
                    idUsuario,
                    nombreCompleto,
                    nombreUsuario,
                    rol,
                    tokenAcceso);
        } finally {
            Arrays.fill(codigo, '\0');
        }
    }

    @Override
    public String reenviarCodigoMfa(String idVerificacion)
            throws ErrorConexionException, ErrorServicioException {

        JsonObject datos = new JsonObject();
        datos.addProperty("idVerificacion", idVerificacion);

        JsonObject respuesta = protocolo.solicitar(
                Operacion.REENVIAR_CODIGO_MFA,
                null,
                datos,
                CodigosRespuesta.CODIGO_REENVIADO);

        return obtenerCadena(respuesta, "idVerificacion");
    }

    @Override
    public void cerrarSesion(String tokenAcceso)
            throws ErrorConexionException, ErrorServicioException {

        protocolo.solicitar(
                Operacion.CERRAR_SESION,
                tokenAcceso,
                null,
                CodigosRespuesta.SESION_CERRADA);
    }

    // ProtocoloServicio acepta textos vacios; la autenticacion no
    private static String obtenerCadena(JsonObject datos, String campo)
            throws ErrorConexionException {

        String valor = ProtocoloServicio.texto(datos, campo, false);
        if (valor.trim().isEmpty()) {
            throw ProtocoloServicio.invalida();
        }
        return valor;
    }
}
