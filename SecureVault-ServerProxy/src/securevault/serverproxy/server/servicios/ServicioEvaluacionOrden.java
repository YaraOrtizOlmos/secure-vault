package securevault.serverproxy.server.servicios;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import securevault.serverproxy.comunicacion.CodigosRespuesta;
import securevault.serverproxy.server.modelos.DocumentoRespaldo;
import securevault.serverproxy.server.modelos.OperacionBitacora;
import securevault.serverproxy.server.modelos.TipoEventoSeguridad;
import securevault.serverproxy.server.persistencia.dao.BitacoraSeguridadDAO;
import securevault.serverproxy.server.persistencia.dao.EventoSeguridadDAO;
import securevault.serverproxy.server.seguridad.DatosCanonicosFirma;
import securevault.serverproxy.server.seguridad.FirmaDigitalUtil;
import securevault.serverproxy.server.modelos.EstadoOrden;
import securevault.serverproxy.server.modelos.OperacionCodigoVerificacion;
import securevault.serverproxy.server.modelos.Orden;
import securevault.serverproxy.server.modelos.PreparacionEvaluacionOrden;
import securevault.serverproxy.server.modelos.ResultadoMFA;
import securevault.serverproxy.server.modelos.Rol;
import securevault.serverproxy.server.persistencia.ConexionBD;
import securevault.serverproxy.server.persistencia.TipoConexion;
import securevault.serverproxy.server.persistencia.dao.DocumentoRespaldoDAO;
import securevault.serverproxy.server.persistencia.dao.OrdenDAO;
import securevault.serverproxy.server.persistencia.dao.UsuarioDAO;

public final class ServicioEvaluacionOrden {

    private static final int VIGENCIA_PREPARACION_SEGUNDOS = 180;
    private static final int VIGENCIA_MAXIMA_MFA_SEGUNDOS = 600;
    private static final int MAXIMO_PREPARACIONES = 1000;
    private static final int MAXIMO_EVALUACIONES_PENDIENTES = 1000;

    private final OrdenDAO ordenDAO;
    private final DocumentoRespaldoDAO documentoDAO;
    private final UsuarioDAO usuarioDAO;
    private final BitacoraSeguridadDAO bitacoraDAO = new BitacoraSeguridadDAO();
    private final EventoSeguridadDAO eventoDAO = new EventoSeguridadDAO();

    private final ServicioMFA servicioMFA;
    private final ServicioIntegridadOrden servicioIntegridadOrden;

    private final Map<String, EvaluacionPendienteMFA>
            evaluacionesPendientesMFA;

    private final Map<String, PreparacionEvaluacionOrden>
            preparacionesEvaluacion;

    public ServicioEvaluacionOrden(
            ServicioMFA servicioMFA,
            ServicioIntegridadOrden servicioIntegridadOrden) {

        this.ordenDAO = new OrdenDAO();
        this.documentoDAO = new DocumentoRespaldoDAO();
        this.usuarioDAO = new UsuarioDAO();

        this.servicioMFA = servicioMFA;
        this.servicioIntegridadOrden = servicioIntegridadOrden;

        this.evaluacionesPendientesMFA = new HashMap<>();
        this.preparacionesEvaluacion = new HashMap<>();
    }

    public ResultadoMFA solicitarCodigoEvaluacion(
            int idAutorizador,
            int idOrden,
            EstadoOrden decision)
            throws SQLException, GeneralSecurityException, IOException {

        if (idOrden <= 0 || !esDecisionValida(decision)) {
            return ResultadoMFA.error(
                    CodigosRespuesta.EVALUACION_INVALIDA);
        }

        if (!esAutorizadorActivo(idAutorizador)) {
            return ResultadoMFA.error(
                    CodigosRespuesta.ACCESO_DENEGADO);
        }

        eliminarEvaluacionesExpiradas();
        eliminarPreparacionesExpiradas();

        if (existeEvaluacionPendiente(idAutorizador, idOrden)
                || obtenerPreparacionEvaluacion(
                        idAutorizador, idOrden) != null) {

            return ResultadoMFA.error(
                    CodigosRespuesta.EVALUACION_INVALIDA);
        }

        if (evaluacionesPendientesMFA.size()
                >= MAXIMO_EVALUACIONES_PENDIENTES) {

            return ResultadoMFA.error(
                    CodigosRespuesta.SERVICIO_NO_DISPONIBLE);
        }

        Orden orden;
        byte[] hashOrdenCanonica;

        try (Connection conexion =
                ConexionBD.abrir(TipoConexion.AUTORIZADOR)) {

            orden = ordenDAO.obtenerOrdenPendiente(
                    conexion, idOrden);

            if (!esOrdenEvaluable(orden, idAutorizador)) {
                if (orden != null && orden.getIdSolicitante() == idAutorizador) {
                    eventoDAO.registrarEvento(idAutorizador, idOrden,
                            TipoEventoSeguridad.ACCESO_NO_AUTORIZADO,
                            "El usuario intentó evaluar una orden propia.",
                            TipoConexion.AUTENTICACION);
                }
                return ResultadoMFA.error(
                        CodigosRespuesta.ORDEN_NO_EVALUABLE);
            }

            hashOrdenCanonica = verificarIntegridad(
                    conexion, orden);

            if (hashOrdenCanonica == null) {
                registrarAlteracion(idAutorizador, idOrden);
                return ResultadoMFA.error(
                        CodigosRespuesta.ALTERACION_DETECTADA);
            }
        }

        Instant fechaInicio = Instant.now();

        ResultadoMFA resultado =
                servicioMFA.solicitarCodigoVerificacion(
                        idAutorizador,
                        idOrden,
                        obtenerOperacion(decision));

        if (CodigosRespuesta.MFA_REQUERIDO.equals(
                resultado.getCodigo())) {

            EvaluacionPendienteMFA evaluacion =
                    new EvaluacionPendienteMFA(
                            idAutorizador,
                            idOrden,
                            orden.getFolio(),
                            hashOrdenCanonica,
                            orden.getFirmaSolicitante(),
                            decision,
                            fechaInicio.plusSeconds(
                                    VIGENCIA_MAXIMA_MFA_SEGUNDOS));

            evaluacionesPendientesMFA.put(
                    resultado.getIdVerificacion(),
                    evaluacion);
        }

        return resultado;
    }

    public ResultadoMFA reenviarCodigoEvaluacion(
            int idAutorizador,
            String idVerificacion)
            throws SQLException {

        eliminarEvaluacionesExpiradas();

        if (!esAutorizadorActivo(idAutorizador)) {
            return ResultadoMFA.error(
                    CodigosRespuesta.ACCESO_DENEGADO);
        }

        EvaluacionPendienteMFA evaluacion =
                evaluacionesPendientesMFA.get(idVerificacion);

        if (evaluacion == null || evaluacion.idAutorizador != idAutorizador) {
            registrarContextoMFAInvalido(idAutorizador, evaluacion);
            return ResultadoMFA.error(
                    CodigosRespuesta.VERIFICACION_INVALIDA);
        }

        ResultadoMFA resultado;
        try {
            resultado = servicioMFA.reenviarCodigo(
                    idVerificacion, idAutorizador, evaluacion.idOrden,
                    obtenerOperacion(evaluacion.decision));
        } finally {
            if (!servicioMFA.estaVerificacionPendiente(idVerificacion)) {
                evaluacionesPendientesMFA.remove(idVerificacion);
            }
        }

        if (CodigosRespuesta.CODIGO_REENVIADO.equals(
                resultado.getCodigo())) {

            evaluacionesPendientesMFA.remove(idVerificacion);

            evaluacionesPendientesMFA.put(
                    resultado.getIdVerificacion(),
                    evaluacion);

        }

        return resultado;
    }

    public String verificarCodigoEvaluacion(
            int idAutorizador,
            String idVerificacion,
            char[] codigo)
            throws SQLException, GeneralSecurityException, IOException {

        try {
            eliminarEvaluacionesExpiradas();
            eliminarPreparacionesExpiradas();

            if (!esAutorizadorActivo(idAutorizador)) {
                return CodigosRespuesta.ACCESO_DENEGADO;
            }

            EvaluacionPendienteMFA evaluacion =
                    evaluacionesPendientesMFA.get(idVerificacion);

            if (evaluacion == null || evaluacion.idAutorizador != idAutorizador) {
                registrarContextoMFAInvalido(idAutorizador, evaluacion);
                return CodigosRespuesta.VERIFICACION_INVALIDA;
            }

            if (preparacionesEvaluacion.size()
                    >= MAXIMO_PREPARACIONES) {

                return CodigosRespuesta.SERVICIO_NO_DISPONIBLE;
            }

            int idOrden = evaluacion.idOrden;
            ResultadoMFA resultado;
            try {
                resultado = servicioMFA.verificarCodigo(
                        idVerificacion, codigo, idAutorizador, idOrden,
                        obtenerOperacion(evaluacion.decision));
            } finally {
                if (!servicioMFA.estaVerificacionPendiente(idVerificacion)) {
                    evaluacionesPendientesMFA.remove(idVerificacion);
                }
            }

            if (!CodigosRespuesta.CODIGO_VERIFICADO.equals(
                    resultado.getCodigo())) {

                return resultado.getCodigo();
            }

            evaluacionesPendientesMFA.remove(idVerificacion);

            if (evaluacion.haExpirado(Instant.now())) {
                return CodigosRespuesta.VERIFICACION_INVALIDA;
            }

            try (Connection conexion =
                    ConexionBD.abrir(TipoConexion.AUTORIZADOR)) {

                Orden orden = ordenDAO.obtenerOrdenPendiente(
                        conexion, idOrden);

                if (!esOrdenEvaluable(orden, idAutorizador)) {
                    return CodigosRespuesta.ORDEN_NO_EVALUABLE;
                }

                byte[] hashActual = verificarIntegridad(
                        conexion, orden);

                if (hashActual == null
                        || !MessageDigest.isEqual(
                                hashActual,
                                evaluacion.hashOrdenCanonica)
                        || !MessageDigest.isEqual(
                                orden.getFirmaSolicitante(),
                                evaluacion.firmaSolicitante)
                        || !orden.getFolio().equals(evaluacion.folio)) {

                    registrarAlteracion(idAutorizador, idOrden);
                    return CodigosRespuesta.ALTERACION_DETECTADA;
                }
            }

            generarPreparacion(evaluacion);

            return CodigosRespuesta.EVALUACION_PREPARADA;

        } finally {
            if (codigo != null) {
                Arrays.fill(codigo, '\0');
            }
        }
    }

    public PreparacionEvaluacionOrden obtenerPreparacionEvaluacion(
            int idAutorizador,
            int idOrden) {

        eliminarPreparacionesExpiradas();

        for (PreparacionEvaluacionOrden preparacion
                : preparacionesEvaluacion.values()) {

            if (preparacion.getIdAutorizador() == idAutorizador
                    && preparacion.getIdOrden() == idOrden) {

                return preparacion;
            }
        }

        return null;
    }

    public Integer obtenerIdOrdenEvaluacion(int idAutorizador, String idVerificacion)
            throws SQLException {
        eliminarEvaluacionesExpiradas();
        EvaluacionPendienteMFA evaluacion = evaluacionesPendientesMFA.get(idVerificacion);
        if (evaluacion == null || evaluacion.idAutorizador != idAutorizador) {
            registrarContextoMFAInvalido(idAutorizador, evaluacion);
            return null;
        }
        return evaluacion.idOrden;
    }

    private void registrarContextoMFAInvalido(int idAutorizador,
            EvaluacionPendienteMFA evaluacion) throws SQLException {
        boolean contextoAjeno = evaluacion != null
                && evaluacion.idAutorizador != idAutorizador;
        eventoDAO.registrarEvento(idAutorizador, null, contextoAjeno
                ? TipoEventoSeguridad.ACCESO_NO_AUTORIZADO : TipoEventoSeguridad.MFA_INVALIDO,
                "El contexto de verificación de evaluación no es válido.",
                TipoConexion.AUTENTICACION);
    }

    public String registrarEvaluacion(int idAutorizador, int idOrden,
            EstadoOrden decision, long fechaEvaluacionEpochMillis,
            byte[] firmaAutorizador)
            throws SQLException, GeneralSecurityException, IOException {

        if (!esAutorizadorActivo(idAutorizador)) {
            return CodigosRespuesta.ACCESO_DENEGADO;
        }
        PreparacionEvaluacionOrden preparacion =
                obtenerPreparacionEvaluacion(idAutorizador, idOrden);
        if (preparacion == null || preparacion.getDecision() != decision
                || preparacion.getFechaEvaluacion().toEpochMilli() != fechaEvaluacionEpochMillis) {
            return CodigosRespuesta.EVALUACION_INVALIDA;
        }

        // Una preparación válida se consume antes de cualquier intento de escritura.
        preparacionesEvaluacion.remove(preparacion.getIdPreparacion());
        if (firmaAutorizador == null || firmaAutorizador.length != 256) {
            registrarFirmaInvalida(idAutorizador, idOrden);
            return CodigosRespuesta.FIRMA_INVALIDA;
        }

        boolean confirmacionIniciada = false;
        try (Connection conexion = ConexionBD.abrir(TipoConexion.AUTORIZADOR)) {
            conexion.setAutoCommit(false);
            try {
                Orden orden = ordenDAO.obtenerOrdenPendienteParaEvaluacion(conexion, idOrden);
                if (!esOrdenEvaluable(orden, idAutorizador)) {
                    conexion.rollback();
                    return CodigosRespuesta.ORDEN_NO_EVALUABLE;
                }
                byte[] hashActual = verificarIntegridad(conexion, orden);
                if (hashActual == null
                        || !MessageDigest.isEqual(hashActual, preparacion.getHashOrdenCanonica())
                        || !MessageDigest.isEqual(orden.getFirmaSolicitante(), preparacion.getFirmaSolicitante())
                        || !orden.getFolio().equals(preparacion.getFolio())) {
                    conexion.rollback();
                    registrarAlteracion(idAutorizador, idOrden);
                    return CodigosRespuesta.ALTERACION_DETECTADA;
                }

                byte[] datos = DatosCanonicosFirma.construirDatosEvaluacion(
                        idAutorizador, idOrden, orden.getFolio(), hashActual,
                        orden.getFirmaSolicitante(), decision, fechaEvaluacionEpochMillis);
                String clave = usuarioDAO.obtenerClavePublicaUsuario(conexion, idAutorizador);
                if (!servicioIntegridadOrden.verificarFirmaRegistrada(datos, firmaAutorizador, clave)) {
                    conexion.rollback();
                    registrarFirmaInvalida(idAutorizador, idOrden);
                    return CodigosRespuesta.FIRMA_INVALIDA;
                }
                if (preparacion.haExpirado(Instant.now())
                        || preparacion.getFechaEvaluacion().isBefore(orden.getFechaRegistro())) {
                    conexion.rollback();
                    return CodigosRespuesta.EVALUACION_INVALIDA;
                }

                if (!ordenDAO.evaluarOrden(conexion, idOrden, idAutorizador,
                        preparacion.getFechaEvaluacion(), decision, firmaAutorizador)) {
                    conexion.rollback();
                    return CodigosRespuesta.ORDEN_NO_EVALUABLE;
                }
                OperacionBitacora operacion = decision == EstadoOrden.APROBADA
                        ? OperacionBitacora.APROBACION : OperacionBitacora.RECHAZO;
                if (!bitacoraDAO.registrarOperacion(conexion, idOrden, operacion,
                        FirmaDigitalUtil.calcularSha256(datos))) {
                    throw new SQLException("No se pudo registrar la evaluación en bitácora.");
                }
                confirmacionIniciada = true;
                conexion.commit();
            } catch (SQLException | GeneralSecurityException | IOException | RuntimeException ex) {
                try {
                    conexion.rollback();
                } catch (SQLException errorRollback) {
                    ex.addSuppressed(errorRollback);
                }
                throw ex;
            }
        } catch (SQLException ex) {
            if (!confirmacionIniciada) {
                throw ex;
            }
            // No repetir la escritura: cotejar la evidencia en una conexión nueva.
            try {
                Orden registrada = ordenDAO.obtenerOrdenEvaluada(idAutorizador, idOrden);
                if (registrada == null || registrada.getEstado() != decision
                        || !preparacion.getFechaEvaluacion().equals(registrada.getFechaEvaluacion())
                        || !preparacion.getFolio().equals(registrada.getFolio())
                        || !MessageDigest.isEqual(firmaAutorizador, registrada.getFirmaAutorizador())
                        || !MessageDigest.isEqual(preparacion.getFirmaSolicitante(),
                                registrada.getFirmaSolicitante())) {
                    throw ex;
                }
            } catch (SQLException errorConsulta) {
                if (errorConsulta != ex) {
                    ex.addSuppressed(errorConsulta);
                }
                throw ex;
            }
        }
        return decision == EstadoOrden.APROBADA
                ? CodigosRespuesta.ORDEN_APROBADA : CodigosRespuesta.ORDEN_RECHAZADA;
    }

    private void registrarAlteracion(int idAutorizador, int idOrden) throws SQLException {
        eventoDAO.registrarEvento(idAutorizador, idOrden, TipoEventoSeguridad.ALTERACION_DETECTADA,
                "Se detectó una alteración durante la evaluación.", TipoConexion.AUTENTICACION);
    }

    private void registrarFirmaInvalida(int idAutorizador, int idOrden) throws SQLException {
        eventoDAO.registrarEvento(idAutorizador, idOrden, TipoEventoSeguridad.FIRMA_INVALIDA,
                "La firma de evaluación no es válida.", TipoConexion.AUTENTICACION);
    }

    private void generarPreparacion(
            EvaluacionPendienteMFA evaluacion) {

        String idPreparacion;

        do {
            idPreparacion = UUID.randomUUID().toString();
        } while (preparacionesEvaluacion.containsKey(idPreparacion));

        Instant fechaEvaluacion =
                Instant.now().truncatedTo(ChronoUnit.MILLIS);

        PreparacionEvaluacionOrden preparacion =
                new PreparacionEvaluacionOrden(
                        idPreparacion,
                        evaluacion.idAutorizador,
                        evaluacion.idOrden,
                        evaluacion.folio,
                        evaluacion.hashOrdenCanonica,
                        evaluacion.firmaSolicitante,
                        evaluacion.decision,
                        fechaEvaluacion,
                        fechaEvaluacion.plusSeconds(
                                VIGENCIA_PREPARACION_SEGUNDOS));

        preparacionesEvaluacion.put(
                idPreparacion, preparacion);
    }

    private byte[] verificarIntegridad(
            Connection conexion,
            Orden orden)
            throws SQLException, GeneralSecurityException, IOException {

        List<DocumentoRespaldo> documentos =
                documentoDAO.obtenerDocumentosOrdenPendiente(
                        conexion, orden.getIdOrden());

        String clavePublicaSolicitante =
                usuarioDAO.obtenerClavePublicaUsuario(
                        conexion, orden.getIdSolicitante());

        return servicioIntegridadOrden.verificarIntegridadOrden(
                orden, documentos, clavePublicaSolicitante);
    }

    private boolean esAutorizadorActivo(int idUsuario)
            throws SQLException {

        Rol rol = usuarioDAO.obtenerRolUsuarioActivo(idUsuario);

        return rol != null
                && "AUTORIZADOR".equals(rol.getDescripcion());
    }

    private boolean esOrdenEvaluable(
            Orden orden, int idAutorizador) {

        return orden != null
                && orden.getEstado() == EstadoOrden.PENDIENTE
                && orden.getIdSolicitante() != idAutorizador;
    }

    private boolean esDecisionValida(EstadoOrden decision) {

        return decision == EstadoOrden.APROBADA
                || decision == EstadoOrden.RECHAZADA;
    }

    private OperacionCodigoVerificacion obtenerOperacion(
            EstadoOrden decision) {

        if (decision == EstadoOrden.APROBADA) {
            return OperacionCodigoVerificacion.APROBAR_ORDEN;
        }

        if (decision == EstadoOrden.RECHAZADA) {
            return OperacionCodigoVerificacion.RECHAZAR_ORDEN;
        }

        throw new IllegalArgumentException(
                "La decisión de evaluación es inválida.");
    }

    private boolean existeEvaluacionPendiente(
            int idAutorizador, int idOrden) {

        for (EvaluacionPendienteMFA evaluacion
                : evaluacionesPendientesMFA.values()) {

            if (evaluacion.idAutorizador == idAutorizador
                    && evaluacion.idOrden == idOrden) {

                return true;
            }
        }

        return false;
    }

    private void eliminarEvaluacionesExpiradas() {
        Instant fechaActual = Instant.now();
        evaluacionesPendientesMFA.entrySet().removeIf(entrada ->
                entrada.getValue().haExpirado(fechaActual)
                || !servicioMFA.estaVerificacionPendiente(entrada.getKey()));
    }

    private void eliminarPreparacionesExpiradas() {

        Instant fechaActual = Instant.now();

        preparacionesEvaluacion.values().removeIf(
                preparacion -> preparacion.haExpirado(fechaActual));
    }

    private static final class EvaluacionPendienteMFA {

        private final int idAutorizador;
        private final int idOrden;
        private final String folio;
        private final byte[] hashOrdenCanonica;
        private final byte[] firmaSolicitante;
        private final EstadoOrden decision;
        private final Instant fechaExpiracion;

        private EvaluacionPendienteMFA(
                int idAutorizador,
                int idOrden,
                String folio,
                byte[] hashOrdenCanonica,
                byte[] firmaSolicitante,
                EstadoOrden decision,
                Instant fechaExpiracion) {

            this.idAutorizador = idAutorizador;
            this.idOrden = idOrden;
            this.folio = folio;
            this.hashOrdenCanonica = hashOrdenCanonica.clone();
            this.firmaSolicitante = firmaSolicitante.clone();
            this.decision = decision;
            this.fechaExpiracion = fechaExpiracion;
        }

        private boolean haExpirado(Instant fechaActual) {
            return !fechaActual.isBefore(fechaExpiracion);
        }
    }
}