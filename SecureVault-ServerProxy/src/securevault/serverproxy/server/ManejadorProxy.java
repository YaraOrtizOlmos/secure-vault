package securevault.serverproxy.server;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.math.BigDecimal;
import java.net.SocketTimeoutException;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.logging.Logger;
import javax.crypto.AEADBadTagException;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocket;
import securevault.serverproxy.comunicacion.CodigosRespuesta;
import securevault.serverproxy.comunicacion.ComunicacionTramas;
import securevault.serverproxy.comunicacion.MensajeAutenticado;
import static securevault.serverproxy.comunicacion.ValidadorMensajes.obtenerCadena;
import static securevault.serverproxy.comunicacion.ValidadorMensajes.obtenerEnteroLargo;
import static securevault.serverproxy.comunicacion.ValidadorMensajes.obtenerBytesBase64;
import static securevault.serverproxy.comunicacion.ValidadorMensajes.obtenerIdentificador;
import securevault.serverproxy.comunicacion.Respuesta;
import securevault.serverproxy.comunicacion.Solicitud;
import securevault.serverproxy.comunicacion.ValidadorMensajes;
import securevault.serverproxy.configuracion.ConfiguracionServidor;
import securevault.serverproxy.seguridad.AutenticacionLlaveCompartida;
import securevault.serverproxy.seguridad.ControlMensajesRepetidos;
import securevault.serverproxy.server.comunicacion.ConversorOrdenJson;
import securevault.serverproxy.server.modelos.DocumentoRespaldo;
import securevault.serverproxy.server.modelos.BitacoraSeguridad;
import securevault.serverproxy.server.modelos.OperacionBitacora;
import securevault.serverproxy.server.modelos.EstadoOrden;
import securevault.serverproxy.server.modelos.Orden;
import securevault.serverproxy.server.modelos.PreparacionEvaluacionOrden;
import securevault.serverproxy.server.servicios.ServicioEvaluacionOrden;
import securevault.serverproxy.server.servicios.ServicioAuditoria;
import securevault.serverproxy.server.modelos.OperacionCodigoVerificacion;
import securevault.serverproxy.server.modelos.OrdenDescifrada;
import securevault.serverproxy.server.modelos.PreparacionRegistroOrden;
import securevault.serverproxy.server.modelos.ResultadoAutorizacion;
import securevault.serverproxy.server.modelos.ResultadoMFA;
import securevault.serverproxy.server.modelos.TipoEventoSeguridad;
import securevault.serverproxy.server.modelos.Usuario;
import securevault.serverproxy.server.persistencia.ConexionBD;
import securevault.serverproxy.server.persistencia.TipoConexion;
import securevault.serverproxy.server.persistencia.dao.EventoSeguridadDAO;
import securevault.serverproxy.server.persistencia.dao.UsuarioDAO;
import securevault.serverproxy.server.seguridad.JwtUtil;
import securevault.serverproxy.server.servicios.ServicioAutenticacion;
import securevault.serverproxy.server.servicios.ServicioAutorizacion;
import securevault.serverproxy.server.servicios.ServicioConsultaOrden;
import securevault.serverproxy.server.servicios.ServicioMFA;
import securevault.serverproxy.server.servicios.ServicioOrden;

public final class ManejadorProxy {

    private static final Logger LOGGER =
            Logger.getLogger(ManejadorProxy.class.getName());

    private final AutenticacionLlaveCompartida autenticacion;
    private final ControlMensajesRepetidos controlMensajes;
    private final ServicioAutenticacion servicioAutenticacion;
    private final ServicioMFA servicioMFA;
    private final JwtUtil jwtUtil;
    private final ServicioAutorizacion servicioAutorizacion;
    private final ServicioOrden servicioOrden;
    private final ServicioConsultaOrden servicioConsultaOrden;
    private final ServicioEvaluacionOrden servicioEvaluacionOrden;
    private final ServicioAuditoria servicioAuditoria;
    private final UsuarioDAO usuarioDAO;
    private final EventoSeguridadDAO eventoSeguridadDAO;
    private final Gson gson;

    public ManejadorProxy(
            AutenticacionLlaveCompartida autenticacion,
            ControlMensajesRepetidos controlMensajes,
            ServicioAutenticacion servicioAutenticacion,
            ServicioMFA servicioMFA,
            JwtUtil jwtUtil,
            ServicioAutorizacion servicioAutorizacion,
            ServicioOrden servicioOrden,
            ServicioConsultaOrden servicioConsultaOrden,
            ServicioEvaluacionOrden servicioEvaluacionOrden,
            ServicioAuditoria servicioAuditoria) {

        this.autenticacion = autenticacion;
        this.controlMensajes = controlMensajes;
        this.servicioAutenticacion = servicioAutenticacion;
        this.servicioMFA = servicioMFA;
        this.jwtUtil = jwtUtil;
        this.servicioAutorizacion = servicioAutorizacion;
        this.servicioOrden = servicioOrden;
        this.servicioConsultaOrden = servicioConsultaOrden;
        this.servicioEvaluacionOrden = servicioEvaluacionOrden;
        this.servicioAuditoria = servicioAuditoria;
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

                case PREPARAR_REGISTRO_ORDEN:
                    return prepararRegistroOrden(solicitud);

                case REGISTRAR_ORDEN:
                    return registrarOrden(solicitud);

                case CONSULTAR_MIS_SOLICITUDES:
                    return consultarMisSolicitudes(solicitud);

                case CONSULTAR_ORDENES_PENDIENTES:
                    return consultarOrdenesPendientes(solicitud);

                case CONSULTAR_DETALLE_ORDEN:
                    return consultarDetalleOrden(solicitud);

                case DESCARGAR_DOCUMENTO:
                    return descargarDocumento(solicitud);

                case INICIAR_EVALUACION_ORDEN:
                    return iniciarEvaluacionOrden(solicitud);
                case CONFIRMAR_MFA_EVALUACION:
                    return confirmarMfaEvaluacion(solicitud);
                case REENVIAR_MFA_EVALUACION:
                    return reenviarMfaEvaluacion(solicitud);
                case REGISTRAR_EVALUACION_ORDEN:
                    return registrarEvaluacionOrden(solicitud);
                case CONSULTAR_BITACORA:
                    return consultarBitacora(solicitud);
                case EJECUTAR_AUDITORIA:
                    return ejecutarAuditoria(solicitud);

                default:
                    return crearRespuestaError(
                            solicitud,
                            CodigosRespuesta.OPERACION_NO_SOPORTADA);
            }

        } catch (AEADBadTagException ex) {
            return crearRespuestaError(solicitud, CodigosRespuesta.ALTERACION_DETECTADA);
        } catch (SQLException | GeneralSecurityException | IOException
                | IllegalStateException | IllegalArgumentException ex) {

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

    private Respuesta procesarReenvioMFA(
            Solicitud solicitud) throws SQLException {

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

    private Respuesta procesarCierreSesion(
            Solicitud solicitud) throws SQLException {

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

    private Respuesta prepararRegistroOrden(
            Solicitud solicitud) throws SQLException {

        ResultadoAutorizacion autorizacion =
                servicioAutorizacion.autorizarOperacion(
                        solicitud.getToken(), "SOLICITANTE");

        if (!autorizacion.estaAutorizado()) {
            return crearRespuestaError(solicitud, autorizacion.getCodigo());
        }

        if (solicitud.getDatos() != null) {
            return crearRespuestaError(
                    solicitud,
                    CodigosRespuesta.SOLICITUD_INVALIDA);
        }

        PreparacionRegistroOrden preparacion =
                servicioOrden.prepararRegistroOrden(autorizacion.getIdUsuario());

        JsonObject datos = new JsonObject();
        datos.addProperty("folio", preparacion.getFolio());
        datos.addProperty("fechaRegistroEpochMillis",
                preparacion.getFechaRegistro().toEpochMilli());

        return new Respuesta(
                solicitud.getIdSolicitud(),
                true,
                CodigosRespuesta.REGISTRO_PREPARADO,
                "Preparación de registro generada.",
                datos);
    }

    private Respuesta registrarOrden(Solicitud solicitud)
            throws SQLException, GeneralSecurityException, IOException {

        ResultadoAutorizacion autorizacion =
                servicioAutorizacion.autorizarOperacion(
                        solicitud.getToken(), "SOLICITANTE");

        if (!autorizacion.estaAutorizado()) {
            return crearRespuestaError(solicitud, autorizacion.getCodigo());
        }

        JsonObject datos = solicitud.getDatos();

        if (datos == null || datos.size() != 7) {
            return crearRespuestaError(
                    solicitud,
                    CodigosRespuesta.SOLICITUD_INVALIDA);
        }

        String folio = obtenerCadena(datos, "folio");
        String montoRecibido = obtenerCadena(datos, "monto");
        String beneficiario = obtenerCadena(datos, "beneficiario");
        String descripcion = obtenerCadena(datos, "descripcion");
        Long fechaRegistro = obtenerEnteroLargo(datos, "fechaRegistroEpochMillis");

        if (folio == null
                || !folio.matches("[A-Z0-9]{4}")
                || fechaRegistro == null
                || fechaRegistro <= 0
                || montoRecibido == null
                || montoRecibido.length() > 100
                || !montoRecibido.matches("[0-9]+\\.[0-9]{2}")
                || beneficiario == null
                || descripcion == null) {

            return crearRespuestaError(
                    solicitud,
                    CodigosRespuesta.DATOS_ORDEN_INVALIDOS);
        }

        byte[] firmaSolicitante = obtenerBytesBase64(
                datos, "firmaSolicitante", 256);

        if (firmaSolicitante == null || firmaSolicitante.length != 256) {
            eventoSeguridadDAO.registrarEvento(autorizacion.getIdUsuario(), null,
                    TipoEventoSeguridad.FIRMA_INVALIDA,
                    "La firma de registro no es válida.", TipoConexion.AUTENTICACION);
            return crearRespuestaError(
                    solicitud,
                    CodigosRespuesta.FIRMA_INVALIDA);
        }

        List<DocumentoRespaldo> documentos = obtenerDocumentosRegistro(datos);

        if (documentos == null) {
            return crearRespuestaError(
                    solicitud,
                    CodigosRespuesta.DOCUMENTO_INVALIDO);
        }

        BigDecimal monto = new BigDecimal(montoRecibido);

        String codigo = servicioOrden.registrarOrden(
                autorizacion.getIdUsuario(),
                folio,
                fechaRegistro,
                monto,
                beneficiario,
                descripcion,
                firmaSolicitante,
                documentos);

        if (!CodigosRespuesta.ORDEN_REGISTRADA.equals(codigo)) {
            return crearRespuestaError(solicitud, codigo);
        }

        return new Respuesta(
                solicitud.getIdSolicitud(),
                true,
                CodigosRespuesta.ORDEN_REGISTRADA,
                "La orden se registró correctamente.",
                null);
    }

    private List<DocumentoRespaldo> obtenerDocumentosRegistro(
            JsonObject datos) {

        JsonElement elemento = datos.get("documentos");

        if (elemento == null || !elemento.isJsonArray()) {
            return null;
        }

        JsonArray documentosJson = elemento.getAsJsonArray();

        if (documentosJson.size() < 1 || documentosJson.size() > 5) {
            return null;
        }

        List<DocumentoRespaldo> documentos = new ArrayList<>();

        for (JsonElement documentoJson : documentosJson) {

            if (!documentoJson.isJsonObject()) {
                return null;
            }

            JsonObject datosDocumento = documentoJson.getAsJsonObject();

            if (datosDocumento.size() != 3) {
                return null;
            }

            DocumentoRespaldo documento =
                    interpretarDocumentoRegistro(datosDocumento);

            if (documento == null) {
                return null;
            }

            documentos.add(documento);
        }

        return documentos;
    }

    private DocumentoRespaldo interpretarDocumentoRegistro(
            JsonObject datos) {

        String nombreArchivo = obtenerCadena(datos, "nombreArchivo");
        Long posicion = obtenerEnteroLargo(datos, "posicion");

        if (nombreArchivo == null
                || posicion == null
                || posicion < 1
                || posicion > 5) {

            return null;
        }

        byte[] archivo = obtenerBytesBase64(
                datos, "archivo", 5 * 1024 * 1024);

        if (archivo == null) {
            return null;
        }

        return new DocumentoRespaldo(
                nombreArchivo,
                archivo,
                null,
                posicion.intValue());
    }

    private Respuesta consultarMisSolicitudes(Solicitud solicitud)
            throws SQLException, GeneralSecurityException {

        ResultadoAutorizacion autorizacion =
                servicioAutorizacion.autorizarOperacion(
                        solicitud.getToken(), "SOLICITANTE");

        if (!autorizacion.estaAutorizado()) {
            return crearRespuestaError(solicitud, autorizacion.getCodigo());
        }

        if (solicitud.getDatos() != null) {
            return crearRespuestaError(
                    solicitud, CodigosRespuesta.SOLICITUD_INVALIDA);
        }

        try {
            List<OrdenDescifrada> ordenes =
                    servicioConsultaOrden.consultarMisSolicitudes(autorizacion.getIdUsuario());
            return crearRespuestaListadoOrdenes(solicitud, ordenes);
        } catch (AEADBadTagException | IllegalArgumentException ex) {
            return registrarAlteracionConsulta(solicitud, autorizacion.getIdUsuario(), null);
        }
    }

    private Respuesta consultarOrdenesPendientes(Solicitud solicitud)
            throws SQLException, GeneralSecurityException {
        ResultadoAutorizacion autorizacion = servicioAutorizacion.autorizarOperacion(
                solicitud.getToken(), "AUTORIZADOR");

        if (!autorizacion.estaAutorizado()) {
            return crearRespuestaError(solicitud, autorizacion.getCodigo());
        }

        if (solicitud.getDatos() != null) {
            return crearRespuestaError(solicitud, CodigosRespuesta.SOLICITUD_INVALIDA);
        }

        try {
            return crearRespuestaListadoOrdenes(solicitud,
                    servicioConsultaOrden.consultarOrdenesPendientes(autorizacion.getIdUsuario()));
        } catch (AEADBadTagException | IllegalArgumentException ex) {
            return registrarAlteracionConsulta(solicitud, autorizacion.getIdUsuario(), null);
        }
    }

    private Respuesta consultarDetalleOrden(Solicitud solicitud)
            throws SQLException, GeneralSecurityException {

        ResultadoAutorizacion autorizacion = servicioAutorizacion.autorizarOperacion(
                solicitud.getToken(), "SOLICITANTE", "AUTORIZADOR");

        if (!autorizacion.estaAutorizado()) {
            return crearRespuestaError(solicitud, autorizacion.getCodigo());
        }

        JsonObject datos = solicitud.getDatos();
        Integer idOrden =
                datos == null
                || datos.size() != 1 ? null : obtenerIdentificador(datos, "idOrden");

        if (idOrden == null) {
            return crearRespuestaError(solicitud, CodigosRespuesta.SOLICITUD_INVALIDA);
        }

        TipoConexion tipo = TipoConexion.valueOf(autorizacion.getRol());

        OrdenDescifrada orden;
        try {
            orden = servicioConsultaOrden.consultarDetalleOrden(
                    autorizacion.getIdUsuario(), idOrden, tipo);
        } catch (AEADBadTagException | IllegalArgumentException ex) {
            return registrarAlteracionConsulta(solicitud, autorizacion.getIdUsuario(), idOrden);
        }

        if (orden == null) {
            return crearRespuestaError(solicitud, CodigosRespuesta.ORDEN_NO_ENCONTRADA);
        }

        List<DocumentoRespaldo> documentos = servicioConsultaOrden.consultarDocumentos(
                autorizacion.getIdUsuario(), idOrden, tipo);

        if (documentos == null) {
            return crearRespuestaError(solicitud, CodigosRespuesta.ORDEN_NO_ENCONTRADA);
        }

        try (Connection conexion = ConexionBD.abrir(TipoConexion.AUTENTICACION)) {
            String solicitante = servicioConsultaOrden.obtenerNombreUsuario(
                    conexion, orden.getOrden().getIdSolicitante());
            Integer idAutorizador = orden.getOrden().getIdAutorizador();
            String autorizador =
                    idAutorizador == null ? null
                    : servicioConsultaOrden.obtenerNombreUsuario(conexion, idAutorizador);
            JsonObject respuesta = new JsonObject();
            respuesta.add("orden", ConversorOrdenJson.convertirDetalleOrden(
                    orden, solicitante, autorizador, documentos));
            return crearRespuestaConsulta(solicitud, respuesta);
        }
    }

    private Respuesta registrarAlteracionConsulta(Solicitud solicitud, int idUsuario,
            Integer idOrden) throws SQLException {
        eventoSeguridadDAO.registrarEvento(idUsuario, idOrden,
                TipoEventoSeguridad.ALTERACION_DETECTADA,
                "Se detectó una alteración al consultar información.",
                TipoConexion.AUTENTICACION);
        return crearRespuestaError(solicitud, CodigosRespuesta.ALTERACION_DETECTADA);
    }

    private Respuesta descargarDocumento(Solicitud solicitud)
            throws SQLException, GeneralSecurityException {
        ResultadoAutorizacion autorizacion = servicioAutorizacion.autorizarOperacion(
                solicitud.getToken(), "SOLICITANTE", "AUTORIZADOR");

        if (!autorizacion.estaAutorizado()) {
            return crearRespuestaError(solicitud, autorizacion.getCodigo());
        }

        JsonObject datos = solicitud.getDatos();
        Integer idDocumento =
                datos == null
                || datos.size() != 1 ? null : obtenerIdentificador(datos, "idDocumento");

        if (idDocumento == null) {
            return crearRespuestaError(solicitud, CodigosRespuesta.SOLICITUD_INVALIDA);
        }

        DocumentoRespaldo documento = servicioConsultaOrden.descargarDocumento(
                autorizacion.getIdUsuario(), idDocumento,
                TipoConexion.valueOf(autorizacion.getRol()));

        if (documento == null) {
            return crearRespuestaError(solicitud, CodigosRespuesta.DOCUMENTO_NO_ENCONTRADO);
        }

        byte[] archivo = documento.getArchivo();
        if (archivo == null) {
            eventoSeguridadDAO.registrarEvento(autorizacion.getIdUsuario(), documento.getIdOrden(),
                    TipoEventoSeguridad.ALTERACION_DETECTADA,
                    "Se detectó una alteración al descargar un documento.",
                    TipoConexion.AUTENTICACION);
            return crearRespuestaError(solicitud, CodigosRespuesta.ALTERACION_DETECTADA);
        }
        JsonObject respuesta = new JsonObject();
        respuesta.addProperty("archivo",
                Base64.getEncoder().encodeToString(archivo));
        return crearRespuestaConsulta(solicitud, respuesta);
    }

    private Respuesta iniciarEvaluacionOrden(Solicitud solicitud)
            throws SQLException, GeneralSecurityException, IOException {
        ResultadoAutorizacion autorizacion = servicioAutorizacion.autorizarOperacion(
                solicitud.getToken(), "AUTORIZADOR");
        if (!autorizacion.estaAutorizado()) {
            return crearRespuestaError(solicitud, autorizacion.getCodigo());
        }
        JsonObject datos = solicitud.getDatos();
        if (datos == null || datos.size() != 2) {
            return crearRespuestaError(solicitud, CodigosRespuesta.SOLICITUD_INVALIDA);
        }
        Integer idOrden = obtenerIdentificador(datos, "idOrden");
        EstadoOrden decision = obtenerDecision(datos);
        if (idOrden == null || decision == null) {
            return crearRespuestaError(solicitud, CodigosRespuesta.EVALUACION_INVALIDA);
        }
        return crearRespuestaMFA(solicitud, servicioEvaluacionOrden.solicitarCodigoEvaluacion(
                autorizacion.getIdUsuario(), idOrden, decision));
    }

    private Respuesta confirmarMfaEvaluacion(Solicitud solicitud)
            throws SQLException, GeneralSecurityException, IOException {
        ResultadoAutorizacion autorizacion = servicioAutorizacion.autorizarOperacion(
                solicitud.getToken(), "AUTORIZADOR");
        if (!autorizacion.estaAutorizado()) {
            return crearRespuestaError(solicitud, autorizacion.getCodigo());
        }
        JsonObject datos = solicitud.getDatos();
        if (datos == null || datos.size() != 2) {
            return crearRespuestaError(solicitud, CodigosRespuesta.SOLICITUD_INVALIDA);
        }
        String idVerificacion = obtenerCadena(datos, "idVerificacion");
        String codigo = obtenerCadena(datos, "codigo");
        if (idVerificacion == null || idVerificacion.trim().isEmpty()
                || codigo == null || !codigo.matches("[0-9]{6}")) {
            return crearRespuestaError(solicitud, CodigosRespuesta.SOLICITUD_INVALIDA);
        }
        int idAutorizador = autorizacion.getIdUsuario();
        Integer idOrden = servicioEvaluacionOrden.obtenerIdOrdenEvaluacion(
                idAutorizador, idVerificacion);
        if (idOrden == null) {
            return crearRespuestaError(solicitud, CodigosRespuesta.VERIFICACION_INVALIDA);
        }
        String resultado = servicioEvaluacionOrden.verificarCodigoEvaluacion(
                idAutorizador, idVerificacion, codigo.toCharArray());
        if (!CodigosRespuesta.EVALUACION_PREPARADA.equals(resultado)) {
            return crearRespuestaError(solicitud, resultado);
        }
        PreparacionEvaluacionOrden preparacion =
                servicioEvaluacionOrden.obtenerPreparacionEvaluacion(idAutorizador, idOrden);
        if (preparacion == null) {
            return crearRespuestaError(solicitud, CodigosRespuesta.EVALUACION_INVALIDA);
        }
        JsonObject respuesta = new JsonObject();
        respuesta.addProperty("idOrden", preparacion.getIdOrden());
        respuesta.addProperty("decision", preparacion.getDecision().name());
        respuesta.addProperty("fechaEvaluacionEpochMillis",
                preparacion.getFechaEvaluacion().toEpochMilli());
        return new Respuesta(solicitud.getIdSolicitud(), true,
                CodigosRespuesta.EVALUACION_PREPARADA,
                "Evaluación preparada correctamente.", respuesta);
    }

    private Respuesta reenviarMfaEvaluacion(Solicitud solicitud) throws SQLException {
        ResultadoAutorizacion autorizacion = servicioAutorizacion.autorizarOperacion(
                solicitud.getToken(), "AUTORIZADOR");
        if (!autorizacion.estaAutorizado()) {
            return crearRespuestaError(solicitud, autorizacion.getCodigo());
        }
        JsonObject datos = solicitud.getDatos();
        String idVerificacion = datos == null || datos.size() != 1
                ? null : obtenerCadena(datos, "idVerificacion");
        if (idVerificacion == null || idVerificacion.trim().isEmpty()) {
            return crearRespuestaError(solicitud, CodigosRespuesta.SOLICITUD_INVALIDA);
        }
        return crearRespuestaMFA(solicitud, servicioEvaluacionOrden.reenviarCodigoEvaluacion(
                autorizacion.getIdUsuario(), idVerificacion));
    }

    private Respuesta registrarEvaluacionOrden(Solicitud solicitud)
            throws SQLException, GeneralSecurityException, IOException {
        ResultadoAutorizacion autorizacion = servicioAutorizacion.autorizarOperacion(
                solicitud.getToken(), "AUTORIZADOR");
        if (!autorizacion.estaAutorizado()) {
            return crearRespuestaError(solicitud, autorizacion.getCodigo());
        }
        JsonObject datos = solicitud.getDatos();
        if (datos == null || datos.size() != 4) {
            return crearRespuestaError(solicitud, CodigosRespuesta.SOLICITUD_INVALIDA);
        }
        Integer idOrden = obtenerIdentificador(datos, "idOrden");
        EstadoOrden decision = obtenerDecision(datos);
        Long fecha = obtenerEnteroLargo(datos, "fechaEvaluacionEpochMillis");
        if (idOrden == null || decision == null || fecha == null || fecha <= 0) {
            return crearRespuestaError(solicitud, CodigosRespuesta.EVALUACION_INVALIDA);
        }
        byte[] firma = obtenerBytesBase64(datos, "firmaAutorizador", 256);
        String codigo = servicioEvaluacionOrden.registrarEvaluacion(
                autorizacion.getIdUsuario(), idOrden, decision, fecha, firma);
        if (!CodigosRespuesta.ORDEN_APROBADA.equals(codigo)
                && !CodigosRespuesta.ORDEN_RECHAZADA.equals(codigo)) {
            return crearRespuestaError(solicitud, codigo);
        }
        return new Respuesta(solicitud.getIdSolicitud(), true, codigo,
                CodigosRespuesta.ORDEN_APROBADA.equals(codigo)
                        ? "La orden fue aprobada." : "La orden fue rechazada.", null);
    }

    private EstadoOrden obtenerDecision(JsonObject datos) {
        String decision = obtenerCadena(datos, "decision");
        if ("APROBADA".equals(decision)) {
            return EstadoOrden.APROBADA;
        }
        if ("RECHAZADA".equals(decision)) {
            return EstadoOrden.RECHAZADA;
        }
        return null;
    }

    private Respuesta consultarBitacora(Solicitud solicitud) throws SQLException {
        ResultadoAutorizacion autorizacion = servicioAutorizacion.autorizarOperacion(
                solicitud.getToken(), "AUDITOR");
        if (!autorizacion.estaAutorizado()) {
            return crearRespuestaError(solicitud, autorizacion.getCodigo());
        }
        if (solicitud.getDatos() != null) {
            return crearRespuestaError(solicitud, CodigosRespuesta.SOLICITUD_INVALIDA);
        }
        JsonArray registros = new JsonArray();
        try (Connection conexion = ConexionBD.abrir(TipoConexion.AUDITOR)) {
            conexion.setReadOnly(true);
            conexion.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
            conexion.setAutoCommit(false);
            try {
                for (Map.Entry<BitacoraSeguridad, Orden> entrada
                        : servicioAuditoria.consultarBitacora(conexion).entrySet()) {
                    BitacoraSeguridad bitacora = entrada.getKey();
                    Orden orden = entrada.getValue();
                    boolean creacion = bitacora.getOperacion() == OperacionBitacora.CREACION;
                    JsonObject registro = new JsonObject();
                    registro.addProperty("idBitacora", bitacora.getIdBitacora());
                    registro.addProperty("idOrden", bitacora.getIdOrden());
                    registro.addProperty("operacion", bitacora.getOperacion().name());
                    byte[] hash = bitacora.getHashOperacion();
                    registro.addProperty("hashOperacion", hash == null
                            ? null : Base64.getEncoder().encodeToString(hash));
                    registro.addProperty("folio", orden == null ? null : orden.getFolio());
                    java.time.Instant fecha = orden == null ? null
                            : creacion ? orden.getFechaRegistro() : orden.getFechaEvaluacion();
                    Integer idUsuario = orden == null ? null
                            : creacion ? Integer.valueOf(orden.getIdSolicitante())
                            : orden.getIdAutorizador();
                    registro.addProperty("fecha", fecha == null ? null : fecha.toString());
                    registro.addProperty("usuario", idUsuario == null ? null
                            : usuarioDAO.obtenerNombreCompletoUsuario(conexion, idUsuario));
                    registro.addProperty("detalle", creacion ? "Creación de orden"
                            : bitacora.getOperacion() == OperacionBitacora.APROBACION
                            ? "Aprobación de orden" : "Rechazo de orden");
                    registro.addProperty("estado", "SIN_VERIFICAR");
                    registros.add(registro);
                }
                conexion.commit();
            } catch (SQLException | RuntimeException ex) {
                try {
                    conexion.rollback();
                } catch (SQLException errorRollback) {
                    ex.addSuppressed(errorRollback);
                }
                throw ex;
            }
        }
        JsonObject respuesta = new JsonObject();
        respuesta.add("registros", registros);
        return crearRespuestaConsulta(solicitud, respuesta);
    }

    private Respuesta ejecutarAuditoria(Solicitud solicitud)
            throws SQLException, GeneralSecurityException, IOException {
        ResultadoAutorizacion autorizacion = servicioAutorizacion.autorizarOperacion(
                solicitud.getToken(), "AUDITOR");
        if (!autorizacion.estaAutorizado()) {
            return crearRespuestaError(solicitud, autorizacion.getCodigo());
        }
        if (solicitud.getDatos() != null) {
            return crearRespuestaError(solicitud, CodigosRespuesta.SOLICITUD_INVALIDA);
        }
        Map<Integer, String> resultados = servicioAuditoria.ejecutarAuditoria(
                autorizacion.getIdUsuario());
        boolean integridadVerificada = true;
        JsonArray elementos = new JsonArray();
        for (Map.Entry<Integer, String> resultado : resultados.entrySet()) {
            JsonObject elemento = new JsonObject();
            elemento.addProperty("idOrden", resultado.getKey());
            elemento.addProperty("codigo", resultado.getValue());
            elementos.add(elemento);
            integridadVerificada &= CodigosRespuesta.INTEGRIDAD_VERIFICADA.equals(resultado.getValue());
        }
        JsonObject datos = new JsonObject();
        datos.addProperty("integridadVerificada", integridadVerificada);
        datos.add("resultados", elementos);
        return new Respuesta(solicitud.getIdSolicitud(), true,
                CodigosRespuesta.AUDITORIA_COMPLETADA, "Auditoría completada.", datos);
    }

    private Respuesta crearRespuestaListadoOrdenes(
            Solicitud solicitud, List<OrdenDescifrada> ordenes) throws SQLException {
        JsonArray arreglo = new JsonArray();
        try (Connection conexion = ConexionBD.abrir(TipoConexion.AUTENTICACION)) {
            for (OrdenDescifrada orden : ordenes) {
                String solicitante = servicioConsultaOrden.obtenerNombreUsuario(
                        conexion, orden.getOrden().getIdSolicitante());

                Integer idAutorizador = orden.getOrden().getIdAutorizador();

                String autorizador = idAutorizador == null ? null
                        : servicioConsultaOrden.obtenerNombreUsuario(conexion, idAutorizador);

                arreglo.add(ConversorOrdenJson.convertirOrden(orden, solicitante, autorizador));
            }
        }
        JsonObject datos = new JsonObject();
        datos.add("ordenes", arreglo);
        return crearRespuestaConsulta(solicitud, datos);
    }

    private Respuesta crearRespuestaConsulta(Solicitud solicitud, JsonObject datos) {
        return new Respuesta(solicitud.getIdSolicitud(), true,
                CodigosRespuesta.CONSULTA_EXITOSA,
                "Consulta realizada correctamente.", datos);
    }

    private Respuesta crearRespuestaMFA(
            Solicitud solicitud, ResultadoMFA resultado) {

        String codigo = resultado.getCodigo();

        if (CodigosRespuesta.MFA_REQUERIDO.equals(codigo)
                || CodigosRespuesta.CODIGO_REENVIADO.equals(codigo)) {

            JsonObject datos = new JsonObject();
            datos.addProperty("idVerificacion", resultado.getIdVerificacion());
            datos.addProperty("vigenciaSegundos", resultado.getVigenciaSegundos());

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
            case CodigosRespuesta.DATOS_ORDEN_INVALIDOS:
                mensaje = "Los datos de la orden no son válidos.";
                break;
            case CodigosRespuesta.REGISTRO_INVALIDO:
                mensaje = "La preparación del registro no es válida "
                        + "o ha expirado.";
                break;
            case CodigosRespuesta.DOCUMENTO_INVALIDO:
                mensaje = "Uno o más documentos no cumplen "
                        + "con las condiciones de registro.";
                break;
            case CodigosRespuesta.FIRMA_INVALIDA:
                mensaje = "No fue posible verificar la firma digital.";
                break;
            case CodigosRespuesta.ORDEN_NO_ENCONTRADA:
                mensaje = "No fue posible encontrar la orden solicitada.";
                break;
            case CodigosRespuesta.DOCUMENTO_NO_ENCONTRADO:
                mensaje = "No fue posible encontrar el documento solicitado.";
                break;
            case CodigosRespuesta.ORDEN_NO_EVALUABLE:
                mensaje = "La orden no puede evaluarse.";
                break;
            case CodigosRespuesta.EVALUACION_INVALIDA:
                mensaje = "La preparación o los datos de evaluación no son válidos.";
                break;
            case CodigosRespuesta.ALTERACION_DETECTADA:
                mensaje = "Se detectó una alteración en la información.";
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
