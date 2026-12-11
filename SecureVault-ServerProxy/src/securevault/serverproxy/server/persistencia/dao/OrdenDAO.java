package securevault.serverproxy.server.persistencia.dao;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.List;
import java.util.HashSet;
import java.util.Set;
import java.util.TimeZone;
import securevault.serverproxy.server.modelos.EstadoOrden;
import securevault.serverproxy.server.modelos.Orden;
import securevault.serverproxy.server.persistencia.ConexionBD;
import securevault.serverproxy.server.persistencia.TipoConexion;

public final class OrdenDAO {

    public int registrarOrden(Connection conexion,
            int idSolicitante,
            Instant fechaRegistro,
            String folio,
            byte[] montoCifrado,
            byte[] beneficiarioCifrado,
            byte[] descripcionCifrada,
            byte[] firmaSolicitante) throws SQLException {

        String consulta = "INSERT INTO ordenes "
                + "(id_solicitante, fecha_registro, folio, monto, "
                + "beneficiario, descripcion, firma_solicitante) "
                + "VALUES (?, ?, ?, ?, ?, ?, ?)";

        try (PreparedStatement ps = conexion.prepareStatement(
                consulta, Statement.RETURN_GENERATED_KEYS)) {

            ps.setInt(1, idSolicitante);
            ps.setTimestamp(2, Timestamp.from(fechaRegistro),
                    obtenerCalendarioUTC());
            ps.setString(3, folio);
            ps.setBytes(4, montoCifrado);
            ps.setBytes(5, beneficiarioCifrado);
            ps.setBytes(6, descripcionCifrada);
            ps.setBytes(7, firmaSolicitante);

            if (ps.executeUpdate() != 1) {
                throw new SQLException("No se pudo registrar la orden.");
            }

            try (ResultSet rs = ps.getGeneratedKeys()) {

                if (rs.next()) {
                    return rs.getInt(1);
                }

                throw new SQLException(
                        "No se obtuvo el identificador de la orden.");
            }
        }
    }

    public List<Orden> obtenerOrdenesSolicitante(int idSolicitante)
            throws SQLException {

        List<Orden> ordenes = new ArrayList<>();

        String consulta = "SELECT * FROM ordenes "
                + "WHERE id_solicitante = ? "
                + "ORDER BY id_orden DESC";

        try (Connection conexion = ConexionBD.abrir(
                TipoConexion.SOLICITANTE);
                PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idSolicitante);

            try (ResultSet rs = ps.executeQuery()) {

                while (rs.next()) {
                    ordenes.add(construirOrden(rs));
                }
            }
        }

        return ordenes;
    }

    public Orden obtenerOrdenSolicitante(int idSolicitante,
            int idOrden) throws SQLException {

        Orden orden = null;

        String consulta = "SELECT * FROM ordenes "
                + "WHERE id_solicitante = ? AND id_orden = ?";

        try (Connection conexion = ConexionBD.abrir(
                TipoConexion.SOLICITANTE);
                PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idSolicitante);
            ps.setInt(2, idOrden);

            try (ResultSet rs = ps.executeQuery()) {

                if (rs.next()) {
                    orden = construirOrden(rs);
                }
            }
        }

        return orden;
    }

    public Orden obtenerOrdenSolicitantePorFolio(int idSolicitante,
            String folio) throws SQLException {

        Orden orden = null;

        String consulta = "SELECT * FROM ordenes "
                + "WHERE id_solicitante = ? AND folio = ?";

        try (Connection conexion = ConexionBD.abrir(
                TipoConexion.SOLICITANTE);
                PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idSolicitante);
            ps.setString(2, folio);

            try (ResultSet rs = ps.executeQuery()) {

                if (rs.next()) {
                    orden = construirOrden(rs);
                }
            }
        }

        return orden;
    }

    public List<Orden> obtenerOrdenesPendientes() throws SQLException {

        List<Orden> ordenes = new ArrayList<>();

        String consulta = "SELECT * FROM ordenes "
                + "WHERE estado = 'PENDIENTE' "
                + "ORDER BY id_orden";

        try (Connection conexion = ConexionBD.abrir(
                TipoConexion.AUTORIZADOR);
                PreparedStatement ps = conexion.prepareStatement(consulta);
                ResultSet rs = ps.executeQuery()) {

            while (rs.next()) {
                ordenes.add(construirOrden(rs));
            }
        }

        return ordenes;
    }

    public Orden obtenerOrdenPendiente(Connection conexion,
            int idOrden) throws SQLException {

        return obtenerOrdenPendiente(conexion, idOrden, false);
    }

    public Orden obtenerOrdenPendienteParaEvaluacion(Connection conexion,
            int idOrden) throws SQLException {
        return obtenerOrdenPendiente(conexion, idOrden, true);
    }

    private Orden obtenerOrdenPendiente(Connection conexion, int idOrden,
            boolean bloquear) throws SQLException {
        Orden orden = null;

        String consulta = "SELECT * FROM ordenes "
                + "WHERE id_orden = ? AND estado = 'PENDIENTE'"
                + (bloquear ? " FOR UPDATE" : "");

        try (PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idOrden);

            try (ResultSet rs = ps.executeQuery()) {

                if (rs.next()) {
                    orden = construirOrden(rs);
                }
            }
        }

        return orden;
    }

    public boolean evaluarOrden(Connection conexion,
            int idOrden,
            int idAutorizador,
            Instant fechaEvaluacion,
            EstadoOrden estado,
            byte[] firmaAutorizador) throws SQLException {

        String consulta = "UPDATE ordenes "
                + "SET id_autorizador = ?, fecha_evaluacion = ?, "
                + "estado = ?, firma_autorizador = ? "
                + "WHERE id_orden = ? AND estado = 'PENDIENTE' "
                + "AND id_solicitante <> ?";

        try (PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idAutorizador);
            ps.setTimestamp(2, Timestamp.from(fechaEvaluacion),
                    obtenerCalendarioUTC());
            ps.setString(3, estado.name());
            ps.setBytes(4, firmaAutorizador);
            ps.setInt(5, idOrden);
            ps.setInt(6, idAutorizador);

            return ps.executeUpdate() == 1;
        }
    }

    public Orden obtenerOrdenEvaluada(int idAutorizador,
            int idOrden) throws SQLException {

        Orden orden = null;

        String consulta = "SELECT * FROM ordenes "
                + "WHERE id_orden = ? AND id_autorizador = ? "
                + "AND estado IN ('APROBADA', 'RECHAZADA')";

        try (Connection conexion = ConexionBD.abrir(
                TipoConexion.AUTORIZADOR);
                PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idOrden);
            ps.setInt(2, idAutorizador);

            try (ResultSet rs = ps.executeQuery()) {

                if (rs.next()) {
                    orden = construirOrden(rs);
                }
            }
        }

        return orden;
    }

    public List<Orden> obtenerTodasLasOrdenes(Connection conexion)
            throws SQLException {

        List<Orden> ordenes = new ArrayList<>();

        String consulta = "SELECT * FROM ordenes ORDER BY id_orden";

        try (PreparedStatement ps = conexion.prepareStatement(consulta);
                ResultSet rs = ps.executeQuery()) {

            while (rs.next()) {
                ordenes.add(construirOrden(rs));
            }
        }

        return ordenes;
    }

    private Orden construirOrden(ResultSet rs) throws SQLException {

        Integer idAutorizador = rs.getInt("id_autorizador");

        if (rs.wasNull()) {
            idAutorizador = null;
        }

        Timestamp fechaRegistro = rs.getTimestamp(
                "fecha_registro", obtenerCalendarioUTC());

        Timestamp fechaEvaluacion = rs.getTimestamp(
                "fecha_evaluacion", obtenerCalendarioUTC());

        return new Orden(
                rs.getInt("id_orden"),
                rs.getInt("id_solicitante"),
                idAutorizador,
                fechaRegistro == null
                        ? null : fechaRegistro.toInstant(),
                fechaEvaluacion == null
                        ? null : fechaEvaluacion.toInstant(),
                rs.getString("folio"),
                rs.getBytes("monto"),
                rs.getBytes("beneficiario"),
                rs.getBytes("descripcion"),
                EstadoOrden.valueOf(rs.getString("estado")),
                rs.getBytes("firma_solicitante"),
                rs.getBytes("firma_autorizador")
        );
    }

    public Set<String> obtenerFolios() throws SQLException {
        String consulta = "SELECT UPPER(folio) FROM ordenes WHERE folio LIKE 'F%'";
        Set<String> folios = new HashSet<>();

        try (Connection conexion = ConexionBD.abrir(TipoConexion.SOLICITANTE);
                PreparedStatement ps = conexion.prepareStatement(consulta);
                ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                folios.add(rs.getString(1));
            }
        }
        return folios;
    }

    public boolean existeFolio(String folio) throws SQLException {
        String consulta = "SELECT 1 FROM ordenes "
                + "WHERE folio = ? LIMIT 1";

        try (Connection conexion = ConexionBD.abrir(
                TipoConexion.SOLICITANTE);
                PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setString(1, folio);

            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    public Orden obtenerOrdenAutorizada(
            Connection conexion,
            int idUsuario,
            int idOrden,
            TipoConexion tipoConexion) throws SQLException {

        String filtro;

        switch (tipoConexion) {
            case SOLICITANTE:
                filtro = "id_solicitante = ?";
                break;

            case AUTORIZADOR:
                filtro = "(estado = 'PENDIENTE' "
                        + "OR id_autorizador = ?) "
                        + "AND id_solicitante <> ?";
                break;

            default:
                throw new IllegalArgumentException(
                        "Tipo de conexión no permitido.");
        }

        String consulta = "SELECT * FROM ordenes "
                + "WHERE id_orden = ? AND " + filtro;

        try (PreparedStatement ps = conexion.prepareStatement(consulta)) {
            ps.setInt(1, idOrden);
            ps.setInt(2, idUsuario);

            if (tipoConexion == TipoConexion.AUTORIZADOR) {
                ps.setInt(3, idUsuario);
            }

            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? construirOrden(rs) : null;
            }
        }
    }

    private Calendar obtenerCalendarioUTC() {
        return Calendar.getInstance(TimeZone.getTimeZone("UTC"));
    }
}
