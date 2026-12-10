package securevault.cliente.servicios.red;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import java.util.Arrays;
import java.util.UUID;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorServicioException;
import securevault.cliente.modelos.UsuarioDTO;
import securevault.cliente.servicios.IAutenticacionServicio;

public class AutenticacionServicioRed implements IAutenticacionServicio {

    private final ClienteSocket clienteSocket = new ClienteSocket();

    @Override
    public String validarCredenciales(
            String usuario, char[] contrasenia)
            throws ErrorConexionException, ErrorServicioException {

        try {
            JsonObject datos = new JsonObject();
            datos.addProperty("nombreUsuario", usuario);
            datos.addProperty("contrasenia", new String(contrasenia));

            Respuesta respuesta = enviarSolicitud(
                    Operacion.VALIDAR_CREDENCIALES,
                    null,
                    datos,
                    CodigosRespuesta.MFA_REQUERIDO);

            return obtenerCadena(respuesta.getDatos(), "idVerificacion");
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

            Respuesta respuesta = enviarSolicitud(
                    Operacion.VERIFICAR_CODIGO_MFA,
                    null,
                    datos,
                    CodigosRespuesta.AUTENTICACION_EXITOSA);

            JsonObject datosUsuario = respuesta.getDatos();
            int idUsuario = obtenerIdUsuario(datosUsuario);

            String nombreCompleto = obtenerCadena(datosUsuario, "nombreCompleto");
            String nombreUsuario = obtenerCadena(datosUsuario, "nombreUsuario");
            String rol = obtenerCadena(datosUsuario, "rol");
            String tokenAcceso = obtenerCadena(datosUsuario, "tokenAcceso");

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

        Respuesta respuesta = enviarSolicitud(
                Operacion.REENVIAR_CODIGO_MFA,
                null,
                datos,
                CodigosRespuesta.CODIGO_REENVIADO);

        return obtenerCadena(respuesta.getDatos(), "idVerificacion");
    }

    @Override
    public void cerrarSesion(String tokenAcceso)
            throws ErrorConexionException, ErrorServicioException {

        enviarSolicitud(
                Operacion.CERRAR_SESION,
                tokenAcceso,
                null,
                CodigosRespuesta.SESION_CERRADA);
    }

    private Respuesta enviarSolicitud(
            Operacion operacion,
            String token,
            JsonObject datos,
            String codigoEsperado)
            throws ErrorConexionException, ErrorServicioException {

        Solicitud solicitud = new Solicitud(
                UUID.randomUUID().toString(),
                operacion,
                token,
                datos);

        Respuesta respuesta = clienteSocket.enviarSolicitud(solicitud);

        if (!respuesta.isExito()) {
            throw new ErrorServicioException(
                    respuesta.getCodigo(),
                    respuesta.getMensaje());
        }

        if (!codigoEsperado.equals(respuesta.getCodigo())) {
            throw new ErrorConexionException(
                    "El servidor devolvió una respuesta inesperada.");
        }

        return respuesta;
    }

    private String obtenerCadena(JsonObject datos, String campo)
            throws ErrorConexionException {

        JsonElement elemento = datos == null ? null : datos.get(campo);

        if (elemento == null
                || !elemento.isJsonPrimitive()
                || !elemento.getAsJsonPrimitive().isString()
                || elemento.getAsString().trim().isEmpty()) {

            throw new ErrorConexionException(
                    "El servidor devolvió datos incompletos o inválidos.");
        }

        return elemento.getAsString();
    }

    private int obtenerIdUsuario(JsonObject datos)
            throws ErrorConexionException {

        JsonElement elemento = datos == null ? null : datos.get("idUsuario");

        if (elemento == null
                || !elemento.isJsonPrimitive()
                || !elemento.getAsJsonPrimitive().isNumber()) {
            throw new ErrorConexionException(
                    "El servidor devolvió un identificador inválido.");
        }

        try {
            int idUsuario = elemento.getAsBigDecimal().intValueExact();

            if (idUsuario <= 0) {
                throw new ErrorConexionException(
                        "El servidor devolvió un identificador inválido.");
            }
            return idUsuario;
        } catch (ArithmeticException | NumberFormatException ex) {
            throw new ErrorConexionException(
                    "El servidor devolvió un identificador inválido.", ex);
        }
    }
}