package securevault.serverproxy.server.persistencia.dao;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import securevault.serverproxy.server.modelos.Rol;
import securevault.serverproxy.server.modelos.Usuario;
import securevault.serverproxy.server.persistencia.ConexionBD;
import securevault.serverproxy.server.persistencia.TipoConexion;

public final class UsuarioDAO {

    public Usuario obtenerUsuarioPorNombreUsuario(String nombreUsuario)
            throws SQLException {
        
        Usuario usuario = null;

        String consulta = "SELECT u.id_usuario, u.id_rol, "
                + "u.nombre_completo, u.nombre_usuario, "
                + "u.contrasenia_hash, u.correo, u.estado, "
                + "r.descripcion "
                + "FROM usuarios u "
                + "INNER JOIN roles r ON r.id_rol = u.id_rol "
                + "WHERE u.nombre_usuario = ?";

        try (Connection conexion = ConexionBD.abrir(TipoConexion.AUTENTICACION);
                PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setString(1, nombreUsuario);

            try (ResultSet rs = ps.executeQuery()) {

                if (rs.next()) {
                    Rol rol = new Rol(
                            rs.getInt("id_rol"),
                            rs.getString("descripcion")
                    );

                    usuario = new Usuario(
                            rs.getInt("id_usuario"),
                            rol,
                            rs.getString("nombre_completo"),
                            rs.getString("nombre_usuario"),
                            rs.getString("contrasenia_hash"),
                            rs.getString("correo"),
                            rs.getBoolean("estado")
                    );
                }
            }
        }

        return usuario;
    }

    public String obtenerCorreoUsuarioActivo(int idUsuario) throws SQLException {

        String correo = null;

        String consulta = "SELECT correo "
                + "FROM usuarios "
                + "WHERE id_usuario = ? AND estado = 1";

        try (Connection conexion = ConexionBD.abrir(TipoConexion.AUTENTICACION);
                PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idUsuario);

            try (ResultSet rs = ps.executeQuery()) {

                if (rs.next()) {
                    correo = rs.getString("correo");
                }
            }
        }

        return correo;
    }

    public String obtenerClavePublicaUsuario(int idUsuario, TipoConexion tipoConexion)
            throws SQLException {

        try (Connection conexion = ConexionBD.abrir(tipoConexion)) {
            return obtenerClavePublicaUsuario(conexion, idUsuario);
        }
    }

    public String obtenerClavePublicaUsuario(Connection conexion, int idUsuario)
            throws SQLException {

        String clavePublica = null;

        String consulta = "SELECT clave_publica "
                + "FROM usuarios "
                + "WHERE id_usuario = ?";

        try (PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idUsuario);

            try (ResultSet rs = ps.executeQuery()) {

                if (rs.next()) {
                    clavePublica = rs.getString("clave_publica");
                }
            }
        }

        return clavePublica;
    }
    
    public String obtenerNombreCompletoUsuario(Connection conexion,
        int idUsuario) throws SQLException {
        String nombreCompleto = null;

        String consulta = "SELECT nombre_completo FROM usuarios "
                + "WHERE id_usuario = ?";

        try (PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idUsuario);

            try (ResultSet rs = ps.executeQuery()) {

                if (rs.next()) {
                    nombreCompleto = rs.getString("nombre_completo");
                }
            }
        }

        return nombreCompleto;
    }
    public boolean esUsuarioActivo(Connection conexion, int idUsuario) throws SQLException {
        String sql = "SELECT id_usuario FROM usuarios "
                + "WHERE id_usuario = ? AND estado = 1 FOR SHARE";

        try (PreparedStatement sentencia = conexion.prepareStatement(sql)) {
            sentencia.setInt(1, idUsuario);

            try (ResultSet resultado = sentencia.executeQuery()) {
                return resultado.next();
            }
        }
    }
    
    public Rol obtenerRolUsuarioActivo(int idUsuario)
            throws SQLException {

        Rol rol = null;

        String consulta = "SELECT r.id_rol, r.descripcion "
                + "FROM usuarios u "
                + "INNER JOIN roles r ON u.id_rol = r.id_rol "
                + "WHERE u.id_usuario = ? AND u.estado = 1";

        try (Connection conexion = ConexionBD.abrir(TipoConexion.AUTENTICACION);
                PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idUsuario);

            try (ResultSet rs = ps.executeQuery()) {

                if (rs.next()) {
                    rol = new Rol(
                            rs.getInt("id_rol"),
                            rs.getString("descripcion")
                    );
                }
            }
        }

        return rol;
    }
    
    public Usuario obtenerUsuarioActivoPorId(int idUsuario)
        throws SQLException {

        Usuario usuario = null;

        String consulta = "SELECT u.id_usuario, u.id_rol, "
                + "u.nombre_completo, u.nombre_usuario, "
                + "u.correo, u.estado, r.descripcion "
                + "FROM usuarios u "
                + "INNER JOIN roles r ON r.id_rol = u.id_rol "
                + "WHERE u.id_usuario = ? AND u.estado = 1";

        try (Connection conexion = ConexionBD.abrir(TipoConexion.AUTENTICACION);
                PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idUsuario);

            try (ResultSet rs = ps.executeQuery()) {

                if (rs.next()) {

                    Rol rol = new Rol(
                            rs.getInt("id_rol"),
                            rs.getString("descripcion")
                    );

                    usuario = new Usuario(
                            rs.getInt("id_usuario"),
                            rol,
                            rs.getString("nombre_completo"),
                            rs.getString("nombre_usuario"),
                            null,
                            rs.getString("correo"),
                            rs.getBoolean("estado")
                    );
                }
            }
        }

        return usuario;
    }
}