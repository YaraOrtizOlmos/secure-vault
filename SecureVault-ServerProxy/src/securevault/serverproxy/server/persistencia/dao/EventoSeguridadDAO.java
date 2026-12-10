package securevault.serverproxy.server.persistencia.dao;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Types;
import securevault.serverproxy.server.modelos.TipoEventoSeguridad;
import securevault.serverproxy.server.persistencia.ConexionBD;
import securevault.serverproxy.server.persistencia.TipoConexion;

public final class EventoSeguridadDAO {

    public void registrarEvento(
            Integer idUsuario,
            Integer idOrden,
            TipoEventoSeguridad tipoEvento,
            String descripcion,
            TipoConexion tipoConexion) throws SQLException {

        try (Connection conexion = ConexionBD.abrir(tipoConexion)) {

            registrarEvento(conexion, idUsuario, idOrden,
                    tipoEvento, descripcion);
        }
    }

    public void registrarEvento(
            Connection conexion,
            Integer idUsuario,
            Integer idOrden,
            TipoEventoSeguridad tipoEvento,
            String descripcion) throws SQLException {

        if (descripcion == null
                || descripcion.trim().isEmpty()
                || descripcion.length() > 255) {

            throw new IllegalArgumentException(
                    "Los datos del evento de seguridad no son válidos.");
        }

        String consulta = "INSERT INTO eventos_seguridad "
                + "(id_usuario, id_orden, fecha_evento, "
                + "tipo_evento, descripcion) "
                + "VALUES (?, ?, UTC_TIMESTAMP(3), ?, ?)";

        try (PreparedStatement ps = conexion.prepareStatement(consulta)) {

            if (idUsuario == null) {
                ps.setNull(1, Types.INTEGER);
            } else {
                ps.setInt(1, idUsuario);
            }

            if (idOrden == null) {
                ps.setNull(2, Types.INTEGER);
            } else {
                ps.setInt(2, idOrden);
            }

            ps.setString(3, tipoEvento.name());
            ps.setString(4, descripcion);

            if (ps.executeUpdate() != 1) {
                throw new SQLException(
                        "No fue posible registrar el evento de seguridad.");
            }
        }
    }
}
