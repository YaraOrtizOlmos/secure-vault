package securevault.serverproxy.server.servicios;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.HashSet;
import java.util.Set;
import java.util.Map;
import securevault.serverproxy.comunicacion.CodigosRespuesta;
import securevault.serverproxy.server.modelos.BitacoraSeguridad;
import securevault.serverproxy.server.modelos.EstadoOrden;
import securevault.serverproxy.server.modelos.OperacionBitacora;
import securevault.serverproxy.server.modelos.Orden;
import securevault.serverproxy.server.modelos.TipoEventoSeguridad;
import securevault.serverproxy.server.persistencia.ConexionBD;
import securevault.serverproxy.server.persistencia.TipoConexion;
import securevault.serverproxy.server.persistencia.dao.BitacoraSeguridadDAO;
import securevault.serverproxy.server.persistencia.dao.DocumentoRespaldoDAO;
import securevault.serverproxy.server.persistencia.dao.EventoSeguridadDAO;
import securevault.serverproxy.server.persistencia.dao.OrdenDAO;
import securevault.serverproxy.server.persistencia.dao.UsuarioDAO;
import securevault.serverproxy.server.seguridad.DatosCanonicosFirma;
import securevault.serverproxy.server.seguridad.FirmaDigitalUtil;

public final class ServicioAuditoria {

    private final OrdenDAO ordenDAO = new OrdenDAO();
    private final DocumentoRespaldoDAO documentoDAO = new DocumentoRespaldoDAO();
    private final BitacoraSeguridadDAO bitacoraDAO = new BitacoraSeguridadDAO();
    private final UsuarioDAO usuarioDAO = new UsuarioDAO();
    private final EventoSeguridadDAO eventoDAO = new EventoSeguridadDAO();
    private final ServicioIntegridadOrden servicioIntegridadOrden;

    public ServicioAuditoria(ServicioIntegridadOrden servicioIntegridadOrden) {
        this.servicioIntegridadOrden = servicioIntegridadOrden;
    }

    // La conexión pertenece al llamante; corresponde exclusivamente al auditor.
    public Map<BitacoraSeguridad, Orden> consultarBitacora(Connection conexion)
            throws SQLException {
        Map<Integer, Orden> ordenes = new LinkedHashMap<>();
        for (Orden orden : ordenDAO.obtenerTodasLasOrdenes(conexion)) {
            ordenes.put(orden.getIdOrden(), orden);
        }
        Map<BitacoraSeguridad, Orden> registros = new LinkedHashMap<>();
        for (BitacoraSeguridad registro : bitacoraDAO.obtenerRegistrosBitacora(conexion)) {
            registros.put(registro, ordenes.get(registro.getIdOrden()));
        }
        return registros;
    }

    public Map<Integer, String> ejecutarAuditoria(int idAuditor)
            throws SQLException, GeneralSecurityException, IOException {
        Map<Integer, String> resultados = new LinkedHashMap<>();
        Set<Integer> ordenesExistentes = new HashSet<>();

        try (Connection conexion = ConexionBD.abrir(TipoConexion.AUDITOR)) {
            conexion.setReadOnly(true);
            conexion.setTransactionIsolation(Connection.TRANSACTION_REPEATABLE_READ);
            conexion.setAutoCommit(false);
            try {
                Map<Integer, List<BitacoraSeguridad>> registros = new LinkedHashMap<>();
                for (BitacoraSeguridad registro : bitacoraDAO.obtenerRegistrosBitacora(conexion)) {
                    registros.computeIfAbsent(registro.getIdOrden(),
                            id -> new ArrayList<>()).add(registro);
                }

                for (Orden orden : ordenDAO.obtenerTodasLasOrdenes(conexion)) {
                    int idOrden = orden.getIdOrden();
                    ordenesExistentes.add(idOrden);
                    boolean integra = verificarOrden(conexion, orden, registros.remove(idOrden));
                    resultados.put(idOrden, integra
                            ? CodigosRespuesta.INTEGRIDAD_VERIFICADA
                            : CodigosRespuesta.ALTERACION_DETECTADA);
                }
                // Registros huérfanos: no omitirlos aunque no haya una orden.
                for (Integer idOrden : registros.keySet()) {
                    resultados.put(idOrden, CodigosRespuesta.ALTERACION_DETECTADA);
                }

                conexion.commit();
            } catch (SQLException | GeneralSecurityException | IOException | RuntimeException ex) {
                try {
                    conexion.rollback();
                } catch (SQLException errorRollback) {
                    ex.addSuppressed(errorRollback);
                }
                throw ex;
            }
        }

        // El perfil AUDITOR no escribe. El evento se registra por AUTENTICACION
        // después de cerrar la instantánea de lectura.
        for (Map.Entry<Integer, String> resultado : resultados.entrySet()) {
            if (CodigosRespuesta.ALTERACION_DETECTADA.equals(resultado.getValue())) {
                Integer idOrden = ordenesExistentes.contains(resultado.getKey())
                        ? resultado.getKey() : null;
                eventoDAO.registrarEvento(idAuditor, idOrden,
                        TipoEventoSeguridad.ALTERACION_DETECTADA,
                        "Se detectó una discrepancia durante la auditoría.",
                        TipoConexion.AUTENTICACION);
            }
        }
        return resultados;
    }

    private boolean verificarOrden(Connection conexion, Orden orden,
            List<BitacoraSeguridad> registros)
            throws SQLException, GeneralSecurityException, IOException {

        if (registros == null || registros.isEmpty()) {
            return false;
        }

        byte[] hashOrden = servicioIntegridadOrden.verificarIntegridadOrden(
                orden, documentoDAO.obtenerDocumentosParaAuditoria(conexion, orden.getIdOrden()),
                usuarioDAO.obtenerClavePublicaUsuario(conexion, orden.getIdSolicitante()));
        if (hashOrden == null) {
            return false;
        }

        if (orden.getEstado() == EstadoOrden.PENDIENTE) {
            return orden.getIdAutorizador() == null && orden.getFechaEvaluacion() == null
                    && orden.getFirmaAutorizador() == null
                    && registros.size() == 1
                    && coincideRegistro(registros, OperacionBitacora.CREACION, hashOrden);
        }

        if (orden.getEstado() != EstadoOrden.APROBADA && orden.getEstado() != EstadoOrden.RECHAZADA) {
            return false;
        }
        if (orden.getIdAutorizador() == null || orden.getIdAutorizador() <= 0
                || orden.getIdAutorizador() == orden.getIdSolicitante()
                || orden.getFechaEvaluacion() == null
                || orden.getFechaEvaluacion().isBefore(orden.getFechaRegistro())
                || orden.getFirmaAutorizador() == null
                || orden.getFirmaAutorizador().length != 256
                || registros.size() != 2
                || !coincideRegistro(registros, OperacionBitacora.CREACION, hashOrden)) {
            return false;
        }

        byte[] datos = DatosCanonicosFirma.construirDatosEvaluacion(
                orden.getIdAutorizador(), orden.getIdOrden(), orden.getFolio(),
                hashOrden, orden.getFirmaSolicitante(), orden.getEstado(),
                orden.getFechaEvaluacion().toEpochMilli());
        String clave = usuarioDAO.obtenerClavePublicaUsuario(conexion, orden.getIdAutorizador());
        if (!servicioIntegridadOrden.verificarFirmaRegistrada(datos, orden.getFirmaAutorizador(), clave)) {
            return false;
        }

        OperacionBitacora operacion = orden.getEstado() == EstadoOrden.APROBADA
                ? OperacionBitacora.APROBACION : OperacionBitacora.RECHAZO;
        return coincideRegistro(registros, operacion, FirmaDigitalUtil.calcularSha256(datos));
    }

    private boolean coincideRegistro(List<BitacoraSeguridad> registros,
            OperacionBitacora operacion, byte[] hash) {
        int coincidencias = 0;
        for (BitacoraSeguridad registro : registros) {
            if (registro.getOperacion() == operacion) {
                if (registro.getHashOperacion() == null
                        || !MessageDigest.isEqual(hash, registro.getHashOperacion())) {
                    return false;
                }
                coincidencias++;
            }
        }
        return coincidencias == 1;
    }
}
