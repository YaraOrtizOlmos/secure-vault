package securevault.serverproxy.server.persistencia.dao;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.Calendar;
import java.util.TimeZone;
import securevault.serverproxy.server.modelos.CodigoVerificacion;
import securevault.serverproxy.server.modelos.EstadoCodigoVerificacion;
import securevault.serverproxy.server.modelos.OperacionCodigoVerificacion;

public final class CodigoVerificacionDAO {

    public int registrarCodigo(Connection conexion,
            int idUsuario,
            Integer idOrden,
            OperacionCodigoVerificacion operacion,
            byte[] codigoHash,
            int vigenciaSegundos) throws SQLException {

        String consulta = "INSERT INTO codigos "
                + "(id_usuario, id_orden, operacion, codigo_hash, "
                + "fecha_generacion, fecha_expiracion) "
                + "VALUES (?, ?, ?, ?, UTC_TIMESTAMP(3), "
                + "DATE_ADD(UTC_TIMESTAMP(3), INTERVAL ? SECOND))";

        try (PreparedStatement ps = conexion.prepareStatement(
                consulta, Statement.RETURN_GENERATED_KEYS)) {

            ps.setInt(1, idUsuario);
            asignarIdOrden(ps, 2, idOrden);
            ps.setString(3, operacion.name());
            ps.setBytes(4, codigoHash);
            ps.setInt(5, vigenciaSegundos);

            if (ps.executeUpdate() != 1) {
                throw new SQLException("No se pudo registrar el código.");
            }

            try (ResultSet rs = ps.getGeneratedKeys()) {

                if (rs.next()) {
                    return rs.getInt(1);
                }

                throw new SQLException(
                        "No se obtuvo el identificador del código.");
            }
        }
    }

    public CodigoVerificacion obtenerCodigoParaVerificacion(
            Connection conexion,
            int idCodigo,
            int idUsuario,
            Integer idOrden,
            OperacionCodigoVerificacion operacion) throws SQLException {

        CodigoVerificacion codigo = null;

        String consulta = "SELECT id_codigo, id_usuario, id_orden, "
                + "operacion, codigo_hash, fecha_generacion, "
                + "fecha_expiracion, intentos, estado "
                + "FROM codigos "
                + "WHERE id_codigo = ? AND id_usuario = ? "
                + "AND id_orden <=> ? AND operacion = ? "
                + "FOR UPDATE";

        try (PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idCodigo);
            ps.setInt(2, idUsuario);
            asignarIdOrden(ps, 3, idOrden);
            ps.setString(4, operacion.name());

            try (ResultSet rs = ps.executeQuery()) {

                if (rs.next()) {

                    Integer orden = rs.getInt("id_orden");

                    if (rs.wasNull()) {
                        orden = null;
                    }

                    codigo = new CodigoVerificacion(
                            rs.getInt("id_codigo"),
                            rs.getInt("id_usuario"),
                            orden,
                            OperacionCodigoVerificacion.valueOf(
                                    rs.getString("operacion")),
                            rs.getBytes("codigo_hash"),
                            rs.getTimestamp("fecha_generacion",
                                    obtenerCalendarioUTC()).toInstant(),
                            rs.getTimestamp("fecha_expiracion",
                                    obtenerCalendarioUTC()).toInstant(),
                            rs.getInt("intentos"),
                            EstadoCodigoVerificacion.valueOf(
                                    rs.getString("estado"))
                    );
                }
            }
        }

        return codigo;
    }

    public Instant obtenerFechaActualBD(Connection conexion)
            throws SQLException {

        String consulta = "SELECT UTC_TIMESTAMP(3) AS fecha_actual";

        try (PreparedStatement ps = conexion.prepareStatement(consulta);
                ResultSet rs = ps.executeQuery()) {

            if (rs.next()) {
                return rs.getTimestamp("fecha_actual",
                        obtenerCalendarioUTC()).toInstant();
            }

            throw new SQLException(
                    "No se pudo obtener la fecha actual de la BD.");
        }
    }

    public boolean actualizarEstadoCodigo(Connection conexion,
            int idCodigo,
            EstadoCodigoVerificacion estado) throws SQLException {

        String consulta = "UPDATE codigos "
                + "SET estado = ? "
                + "WHERE id_codigo = ? AND estado = 'VIGENTE'";

        switch (estado) {
            case USADO:
                consulta += " AND fecha_generacion <= UTC_TIMESTAMP(3)"
                        + " AND fecha_expiracion > UTC_TIMESTAMP(3)";
                break;

            case VENCIDO:
                consulta += " AND fecha_expiracion <= UTC_TIMESTAMP(3)";
                break;

            case CANCELADO:
                consulta += " AND fecha_expiracion > UTC_TIMESTAMP(3)";
                break;

            default:
                throw new IllegalArgumentException(
                        "Transición de estado no permitida.");
        }

        try (PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setString(1, estado.name());
            ps.setInt(2, idCodigo);

            return ps.executeUpdate() == 1;
        }
    }

    public boolean registrarIntentoFallido(Connection conexion,
            int idCodigo,
            int intentos,
            EstadoCodigoVerificacion estado) throws SQLException {

        String consulta = "UPDATE codigos "
                + "SET intentos = ?, estado = ? "
                + "WHERE id_codigo = ? AND estado = 'VIGENTE' "
                + "AND fecha_generacion <= UTC_TIMESTAMP(3) "
                + "AND fecha_expiracion > UTC_TIMESTAMP(3)";

        try (PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, intentos);
            ps.setString(2, estado.name());
            ps.setInt(3, idCodigo);

            return ps.executeUpdate() == 1;
        }
    }

    private void asignarIdOrden(PreparedStatement ps,
            int posicion, Integer idOrden) throws SQLException {

        if (idOrden == null) {
            ps.setNull(posicion, Types.INTEGER);
        } else {
            ps.setInt(posicion, idOrden);
        }
    }

    private Calendar obtenerCalendarioUTC() {
        return Calendar.getInstance(TimeZone.getTimeZone("UTC"));
    }
}
