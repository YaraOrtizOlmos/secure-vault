package securevault.serverproxy.server;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.logging.Logger;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocket;
import securevault.serverproxy.comunicacion.CodigosRespuesta;
import securevault.serverproxy.comunicacion.ComunicacionTramas;
import securevault.serverproxy.comunicacion.MensajeAutenticado;
import securevault.serverproxy.comunicacion.Respuesta;
import securevault.serverproxy.comunicacion.Solicitud;
import securevault.serverproxy.comunicacion.ValidadorMensajes;
import securevault.serverproxy.configuracion.ConfiguracionServidor;
import securevault.serverproxy.seguridad.AutenticacionLlaveCompartida;
import securevault.serverproxy.seguridad.ControlMensajesRepetidos;
import securevault.serverproxy.server.modelos.OperacionCodigoVerificacion;
import securevault.serverproxy.server.modelos.ResultadoMFA;
import securevault.serverproxy.server.modelos.TipoEventoSeguridad;
import securevault.serverproxy.server.modelos.Usuario;
import securevault.serverproxy.server.persistencia.TipoConexion;
import securevault.serverproxy.server.persistencia.dao.EventoSeguridadDAO;
import securevault.serverproxy.server.persistencia.dao.UsuarioDAO;
import securevault.serverproxy.server.seguridad.JwtUtil;
import securevault.serverproxy.server.servicios.ServicioAutenticacion;
import securevault.serverproxy.server.servicios.ServicioAutorizacion;
import securevault.serverproxy.server.servicios.ServicioMFA;

public final class ManejadorProxy {

    private static final Logger LOGGER =
            Logger.getLogger(ManejadorProxy.class.getName());

    private final AutenticacionLlaveCompartida autenticacion;
    private final ControlMensajesRepetidos controlMensajes;
    private final ServicioAutenticacion servicioAutenticacion;
    private final ServicioMFA servicioMFA;
    private final JwtUtil jwtUtil;
    private final ServicioAutorizacion servicioAutorizacion;
    private final UsuarioDAO usuarioDAO;
    private final EventoSeguridadDAO eventoSeguridadDAO;
    private final Gson gson;

    public ManejadorProxy(
            AutenticacionLlaveCompartida autenticacion,
            ControlMensajesRepetidos controlMensajes,
            ServicioAutenticacion servicioAutenticacion,
            ServicioMFA servicioMFA,
            JwtUtil jwtUtil,
            ServicioAutorizacion servicioAutorizacion) {

        this.autenticacion = autenticacion;
        this.controlMensajes = controlMensajes;
        this.servicioAutenticacion = servicioAutenticacion;
        this.servicioMFA = servicioMFA;
        this.jwtUtil = jwtUtil;
        this.servicioAutorizacion = servicioAutorizacion;
        this.usuarioDAO = new UsuarioDAO();
        this.eventoSeguridadDAO = new EventoSeguridadDAO();
        this.gson = new GsonBuilder().serializeNulls().create();
    }

    public void atenderProxy(SSLSocket socket) {

        try (SSLSocket conexion = socket) {

            conexion.setSoTimeout(ConfiguracionServidor.getTiempoLectura());
            
            conexion.startHandshake();

            String trama = ComunicacionTramas.recibirTrama(
                    conexion,
                    ConfiguracionServidor.getLimiteTrama(),
                    ConfiguracionServidor.getTiempoLectura(),
                    ConfiguracionServidor.getPlazoMaximoTrama());

            MensajeAutenticado mensaje =
                    ValidadorMensajes.interpretarMensajeAutenticado(trama);

            if (!autenticacion.verificarAutenticidadMensaje(
                    mensaje,
                    AutenticacionLlaveCompartida.PROXY_SERVIDOR)) {
                LOGGER.warning("Se recibió un mensaje no autenticado.");
                return;
            }

            if (!controlMensajes.validarYRegistrarMensaje(
                    mensaje.getIdentificadorMensaje(),
                    mensaje.getFechaGeneracion())) {
                LOGGER.warning(
                        "Mensaje rechazado por el control de vigencia "
                        + "o repetición.");
                return;
            }

            Solicitud solicitud =
                    ValidadorMensajes.interpretarSolicitud(
                            mensaje.getContenido());

            Respuesta respuesta = procesarSolicitud(solicitud);

            enviarRespuestaAutenticada(conexion, respuesta);

        } catch (SocketTimeoutException ex) {
            LOGGER.warning(
                    "Se agotó el tiempo de espera de la conexión.");

        } catch (EOFException ex) {
            LOGGER.warning(
                    "La conexión terminó antes de completar la comunicación.");

        } catch (SSLException ex) {
            LOGGER.warning(
                    "Ocurrió un fallo durante la comunicación TLS.");

        } catch (JsonParseException ex) {
            LOGGER.warning(
                    "Se recibió un mensaje con una estructura JSON inválida.");

        } catch (GeneralSecurityException ex) {
            LOGGER.severe(
                    "No fue posible completar el procesamiento criptográfico.");

        } catch (IOException ex) {
            LOGGER.warning(
                    "Ocurrió un error durante la comunicación con el proxy.");

        } catch (IllegalArgumentException | IllegalStateException ex) {
            LOGGER.severe(
                    "Ocurrió un error interno durante el procesamiento.");
        }
    }

    private Respuesta procesarSolicitud(Solicitud solicitud) {
        try {
            switch (solicitud.getOperacion()) {
                case PING:
                    return new Respuesta(
                            solicitud.getIdSolicitud(),
                            true,
                            CodigosRespuesta.OK,
                            "Servidor disponible.",
                            new JsonObject());

                case VALIDAR_CREDENCIALES:
                    return procesarValidacionCredenciales(solicitud);

                case VERIFICAR_CODIGO_MFA:
                    return procesarVerificacionMFA(solicitud);

                case REENVIAR_CODIGO_MFA:
                    return procesarReenvioMFA(solicitud);

                case CERRAR_SESION:
                    return procesarCierreSesion(solicitud);

                default:
                    return crearRespuestaError(
                            solicitud,
                            CodigosRespuesta.OPERACION_NO_SOPORTADA);
            }
        } catch (SQLException | IllegalStateException
                | IllegalArgumentException ex) {
            LOGGER.severe(
                    "No fue posible completar la operación solicitada.");
            return crearRespuestaError(
                    solicitud,
                    CodigosRespuesta.ERROR_INTERNO);
        }
    }

    private Respuesta procesarValidacionCredenciales(
            Solicitud solicitud) throws SQLException {

        JsonObject datos = solicitud.getDatos();

        if (solicitud.getToken() != null
                || datos == null
                || datos.size() != 2) {

            return crearRespuestaError(
                    solicitud,
                    CodigosRespuesta.SOLICITUD_INVALIDA);
        }

        String nombreUsuario = obtenerCadena(datos, "nombreUsuario");
        String contrasenia = obtenerCadena(datos, "contrasenia");

        if (nombreUsuario == null
                || nombreUsuario.trim().isEmpty()
                || contrasenia == null
                || contrasenia.isEmpty()) {
            return crearRespuestaError(
                    solicitud,
                    CodigosRespuesta.SOLICITUD_INVALIDA);
        }

        Usuario usuario = servicioAutenticacion.validarCredenciales(
                nombreUsuario,
                contrasenia.toCharArray());

        if (usuario == null) {
            return crearRespuestaError(
                    solicitud,
                    CodigosRespuesta.CREDENCIALES_INVALIDAS);
        }

        ResultadoMFA resultado =
                servicioMFA.solicitarCodigoVerificacion(
                        usuario.getIdUsuario(),
                        null,
                        OperacionCodigoVerificacion.INICIO_SESION);

        return crearRespuestaMFA(solicitud, resultado);
    }

    private Respuesta procesarVerificacionMFA(
            Solicitud solicitud) throws SQLException {

        JsonObject datos = solicitud.getDatos();

        if (solicitud.getToken() != null
                || datos == null
                || datos.size() != 2) {

            return crearRespuestaError(
                    solicitud,
                    CodigosRespuesta.SOLICITUD_INVALIDA);
        }

        String idVerificacion = obtenerCadena(datos, "idVerificacion");
        String codigo = obtenerCadena(datos, "codigo");

        if (idVerificacion == null
                || idVerificacion.trim().isEmpty()
                || codigo == null
                || !codigo.matches("[0-9]{6}")) {
            return crearRespuestaError(
                    solicitud,
                    CodigosRespuesta.SOLICITUD_INVALIDA);
        }

        ResultadoMFA resultado = servicioMFA.verificarCodigo(
                idVerificacion,
                codigo.toCharArray(),
                null,
                null,
                OperacionCodigoVerificacion.INICIO_SESION);

        if (!CodigosRespuesta.CODIGO_VERIFICADO.equals(
                resultado.getCodigo())) {
            return crearRespuestaError(
                    solicitud,
                    resultado.getCodigo());
        }

        Usuario usuario = usuarioDAO.obtenerUsuarioActivoPorId(
                resultado.getIdUsuario());

        if (usuario == null) {
            eventoSeguridadDAO.registrarEvento(
                    null,
                    null,
                    TipoEventoSeguridad.ACCESO_NO_AUTORIZADO,
                    "El usuario no existe o se encuentra inactivo.",
                    TipoConexion.AUTENTICACION);

            return crearRespuestaError(
                    solicitud,
                    CodigosRespuesta.ACCESO_DENEGADO);
        }

        String rol = usuario.getRol().getDescripcion();
        String tokenAcceso = jwtUtil.generarToken(usuario.getIdUsuario(), rol);

        eventoSeguridadDAO.registrarEvento(
                usuario.getIdUsuario(),
                null,
                TipoEventoSeguridad.INICIO_SESION,
                "El usuario inició sesión correctamente.",
                TipoConexion.AUTENTICACION);

        JsonObject datosRespuesta = new JsonObject();
        datosRespuesta.addProperty("idUsuario", usuario.getIdUsuario());
        datosRespuesta.addProperty("nombreUsuario", usuario.getNombreUsuario());
        datosRespuesta.addProperty("nombreCompleto", usuario.getNombreCompleto());
        datosRespuesta.addProperty("rol", rol);
        datosRespuesta.addProperty("tokenAcceso", tokenAcceso);

        return new Respuesta(
                solicitud.getIdSolicitud(),
                true,
                CodigosRespuesta.AUTENTICACION_EXITOSA,
                "Inicio de sesión exitoso.",
                datosRespuesta);
    }

    private Respuesta procesarReenvioMFA(Solicitud solicitud) throws SQLException {

        JsonObject datos = solicitud.getDatos();

        if (solicitud.getToken() != null
                || datos == null
                || datos.size() != 1) {

            return crearRespuestaError(
                    solicitud,
                    CodigosRespuesta.SOLICITUD_INVALIDA);
        }

        String idVerificacion = obtenerCadena(datos, "idVerificacion");

        if (idVerificacion == null || idVerificacion.trim().isEmpty()) {
            return crearRespuestaError(
                    solicitud,
                    CodigosRespuesta.SOLICITUD_INVALIDA);
        }

        ResultadoMFA resultado = servicioMFA.reenviarCodigo(
                idVerificacion,
                null,
                null,
                OperacionCodigoVerificacion.INICIO_SESION);

        return crearRespuestaMFA(solicitud, resultado);
    }

    private Respuesta procesarCierreSesion(Solicitud solicitud) throws SQLException {

        if (solicitud.getDatos() != null) {
            return crearRespuestaError(
                    solicitud,
                    CodigosRespuesta.SOLICITUD_INVALIDA);
        }

        String codigo = servicioAutorizacion.cerrarSesion(solicitud.getToken());

        if (CodigosRespuesta.SESION_CERRADA.equals(codigo)) {
            return new Respuesta(
                    solicitud.getIdSolicitud(),
                    true,
                    codigo,
                    "Sesión cerrada correctamente.",
                    null);
        }

        return crearRespuestaError(solicitud, codigo);
    }

    private Respuesta crearRespuestaMFA(Solicitud solicitud, ResultadoMFA resultado) {
        String codigo = resultado.getCodigo();

        if (CodigosRespuesta.MFA_REQUERIDO.equals(codigo)
                || CodigosRespuesta.CODIGO_REENVIADO.equals(codigo)) {

            JsonObject datos = new JsonObject();
            datos.addProperty("idVerificacion",resultado.getIdVerificacion());
            datos.addProperty("vigenciaSegundos",resultado.getVigenciaSegundos());

            String mensaje =
                    CodigosRespuesta.MFA_REQUERIDO.equals(codigo)
                    ? "Se envió el código de verificación."
                    : "Se reenvió el código de verificación.";

            return new Respuesta(
                    solicitud.getIdSolicitud(),
                    true,
                    codigo,
                    mensaje,
                    datos);
        }

        return crearRespuestaError(solicitud, codigo);
    }

    private Respuesta crearRespuestaError(Solicitud solicitud, String codigo) {

        String mensaje;

        switch (codigo) {
            case CodigosRespuesta.SOLICITUD_INVALIDA:
                mensaje = "Los datos de la solicitud no son válidos.";
                break;

            case CodigosRespuesta.CREDENCIALES_INVALIDAS:
                mensaje = "Las credenciales proporcionadas no son válidas.";
                break;

            case CodigosRespuesta.CODIGO_INVALIDO:
                mensaje = "El código de verificación no es válido.";
                break;

            case CodigosRespuesta.CODIGO_EXPIRADO:
                mensaje = "El código o proceso de verificación ha expirado.";
                break;

            case CodigosRespuesta.VERIFICACION_INVALIDA:
                mensaje = "El proceso de verificación no es válido.";
                break;

            case CodigosRespuesta.LIMITE_INTENTOS_ALCANZADO:
                mensaje = "Se alcanzó el límite de intentos.";
                break;

            case CodigosRespuesta.LIMITE_REENVIOS_ALCANZADO:
                mensaje = "Se alcanzó el límite de reenvíos.";
                break;

            case CodigosRespuesta.REENVIO_NO_DISPONIBLE:
                mensaje = "Debes esperar antes de solicitar otro código.";
                break;

            case CodigosRespuesta.ERROR_ENVIO_CODIGO:
                mensaje = "No fue posible enviar el código de verificación.";
                break;

            case CodigosRespuesta.TOKEN_INVALIDO:
                mensaje = "El token de acceso no es válido.";
                break;

            case CodigosRespuesta.TOKEN_EXPIRADO:
                mensaje = "La sesión ha expirado.";
                break;

            case CodigosRespuesta.TOKEN_REVOCADO:
                mensaje = "La sesión ya no es válida.";
                break;

            case CodigosRespuesta.ACCESO_DENEGADO:
                mensaje = "No tienes autorización para realizar la operación.";
                break;

            case CodigosRespuesta.OPERACION_NO_SOPORTADA:
                mensaje = "La operación solicitada no está disponible.";
                break;

            default:
                codigo = CodigosRespuesta.ERROR_INTERNO;
                mensaje = "No fue posible completar la operación.";
                break;
        }

        return new Respuesta(
                solicitud.getIdSolicitud(),
                false,
                codigo,
                mensaje,
                null);
    }

    private String obtenerCadena(JsonObject datos, String nombre) {
        JsonElement elemento = datos.get(nombre);
        
        if (elemento == null
                || !elemento.isJsonPrimitive()
                || !elemento.getAsJsonPrimitive().isString()) {
            return null;
        }

        return elemento.getAsString();
    }

    private void enviarRespuestaAutenticada(
            SSLSocket socket, Respuesta respuesta)
            throws IOException, GeneralSecurityException {

        String contenido = gson.toJson(respuesta);

        MensajeAutenticado mensajeRespuesta =
                autenticacion.crearMensajeAutenticado(
                        contenido,
                        AutenticacionLlaveCompartida.SERVIDOR_PROXY);

        String tramaRespuesta = gson.toJson(mensajeRespuesta);

        DataOutputStream salida = new DataOutputStream(socket.getOutputStream());

        ComunicacionTramas.enviarTrama(
                salida,
                tramaRespuesta,
                ConfiguracionServidor.getLimiteTrama());
    }
}
