package securevault.serverproxy.server.persistencia.dao;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import securevault.serverproxy.server.modelos.BitacoraSeguridad;
import securevault.serverproxy.server.modelos.OperacionBitacora;

public final class BitacoraSeguridadDAO {

    public boolean registrarOperacion(Connection conexion,
            int idOrden,
            OperacionBitacora operacion,
            byte[] hashOperacion) throws SQLException {

        String consulta = "INSERT INTO bitacora_seguridad "
                + "(id_orden, operacion, hash_operacion) "
                + "VALUES (?, ?, ?)";

        try (PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idOrden);
            ps.setString(2, operacion.name());
            ps.setBytes(3, hashOperacion);

            return ps.executeUpdate() == 1;
        }
    }

    public List<BitacoraSeguridad> obtenerRegistrosBitacora(
            Connection conexion) throws SQLException {

        List<BitacoraSeguridad> registros = new ArrayList<>();

        String consulta = "SELECT * FROM bitacora_seguridad "
                + "ORDER BY id_bitacora";

        try (PreparedStatement ps = conexion.prepareStatement(consulta);
                ResultSet rs = ps.executeQuery()) {

            while (rs.next()) {

                registros.add(new BitacoraSeguridad(
                        rs.getInt("id_bitacora"),
                        rs.getInt("id_orden"),
                        OperacionBitacora.valueOf(
                                rs.getString("operacion")),
                        rs.getBytes("hash_operacion")
                ));
            }
        }

        return registros;
    }
}