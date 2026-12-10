package securevault.serverproxy.server.persistencia.dao;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Calendar;
import java.util.TimeZone;
import securevault.serverproxy.server.persistencia.ConexionBD;
import securevault.serverproxy.server.persistencia.TipoConexion;

public final class TokenRevocadoDAO {

    public boolean registrarTokenRevocado(int idUsuario,
            byte[] tokenHash,
            Instant fechaExpiracion) throws SQLException {

        try (Connection conexion =
                ConexionBD.abrir(TipoConexion.AUTENTICACION)) {

            return registrarTokenRevocado(
                    conexion, idUsuario, tokenHash, fechaExpiracion);
        }
    }

    public boolean registrarTokenRevocado(Connection conexion,
            int idUsuario, byte[] tokenHash,
            Instant fechaExpiracion) throws SQLException {

        String consulta = "INSERT INTO tokens_revocados "
                + "(id_usuario, token_hash, fecha_revocacion, "
                + "fecha_expiracion) VALUES (?, ?, UTC_TIMESTAMP(3), ?)";

        try (PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idUsuario);
            ps.setBytes(2, tokenHash);
            ps.setTimestamp(3, Timestamp.from(fechaExpiracion),
                    Calendar.getInstance(TimeZone.getTimeZone("UTC")));

            return ps.executeUpdate() == 1;
        }
    }

    public boolean esTokenRevocado(byte[] tokenHash)
            throws SQLException {

        String consulta = "SELECT 1 FROM tokens_revocados "
                + "WHERE token_hash = ?";

        try (Connection conexion = ConexionBD.abrir(TipoConexion.AUTENTICACION);
                PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setBytes(1, tokenHash);

            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }
}
