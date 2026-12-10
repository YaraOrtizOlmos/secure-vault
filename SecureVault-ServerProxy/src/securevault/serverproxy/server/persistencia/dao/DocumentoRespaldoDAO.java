
package securevault.serverproxy.server.persistencia.dao;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import securevault.serverproxy.server.modelos.DocumentoRespaldo;
import securevault.serverproxy.server.modelos.DocumentoRespaldo.DatosDocumento;
import securevault.serverproxy.server.persistencia.ConexionBD;
import securevault.serverproxy.server.persistencia.TipoConexion;

public final class DocumentoRespaldoDAO {

    public boolean registrarDocumento(Connection conexion,
            int idOrden,
            String nombreArchivo,
            byte[] archivo,
            byte[] hashDocumento,
            int posicion) throws SQLException {

        String consulta = "INSERT INTO documentos_respaldo "
                + "(id_orden, nombre_archivo, archivo, "
                + "hash_documento, posicion) "
                + "VALUES (?, ?, ?, ?, ?)";

        try (PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idOrden);
            ps.setString(2, nombreArchivo);
            ps.setBytes(3, archivo);
            ps.setBytes(4, hashDocumento);
            ps.setInt(5, posicion);

            return ps.executeUpdate() == 1;
        }
    }

    public List<DatosDocumento> obtenerDocumentosSolicitante(
            int idSolicitante,
            int idOrden) throws SQLException {

        List<DatosDocumento> documentos = new ArrayList<>();

        String consulta = "SELECT d.id_documento, "
                + "d.nombre_archivo, d.posicion "
                + "FROM documentos_respaldo d "
                + "INNER JOIN ordenes o ON o.id_orden = d.id_orden "
                + "WHERE d.id_orden = ? AND o.id_solicitante = ? "
                + "ORDER BY d.posicion";

        try (Connection conexion = ConexionBD.abrir(
                TipoConexion.SOLICITANTE);
                PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idOrden);
            ps.setInt(2, idSolicitante);

            try (ResultSet rs = ps.executeQuery()) {

                while (rs.next()) {
                    documentos.add(new DatosDocumento(
                            rs.getInt("id_documento"),
                            rs.getString("nombre_archivo"),
                            rs.getInt("posicion")
                    ));
                }
            }
        }

        return documentos;
    }

    public DocumentoRespaldo obtenerDocumentoSolicitante(
            int idSolicitante,
            int idOrden,
            int idDocumento) throws SQLException {

        DocumentoRespaldo documento = null;

        String consulta = "SELECT d.* "
                + "FROM documentos_respaldo d "
                + "INNER JOIN ordenes o ON o.id_orden = d.id_orden "
                + "WHERE d.id_orden = ? AND d.id_documento = ? "
                + "AND o.id_solicitante = ?";

        try (Connection conexion = ConexionBD.abrir(
                TipoConexion.SOLICITANTE);
                PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idOrden);
            ps.setInt(2, idDocumento);
            ps.setInt(3, idSolicitante);

            try (ResultSet rs = ps.executeQuery()) {

                if (rs.next()) {
                    documento = construirDocumento(rs);
                }
            }
        }

        return documento;
    }

    public List<DocumentoRespaldo> obtenerDocumentosOrdenPendiente(
            Connection conexion,
            int idOrden) throws SQLException {

        List<DocumentoRespaldo> documentos = new ArrayList<>();

        String consulta = "SELECT d.* "
                + "FROM documentos_respaldo d "
                + "INNER JOIN ordenes o ON o.id_orden = d.id_orden "
                + "WHERE d.id_orden = ? AND o.estado = 'PENDIENTE' "
                + "ORDER BY d.posicion";

        try (PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idOrden);

            try (ResultSet rs = ps.executeQuery()) {

                while (rs.next()) {
                    documentos.add(construirDocumento(rs));
                }
            }
        }

        return documentos;
    }

    public List<DocumentoRespaldo> obtenerDocumentosParaAuditoria(
            Connection conexion,
            int idOrden) throws SQLException {

        List<DocumentoRespaldo> documentos = new ArrayList<>();

        String consulta = "SELECT * FROM documentos_respaldo "
                + "WHERE id_orden = ? ORDER BY posicion";

        try (PreparedStatement ps = conexion.prepareStatement(consulta)) {

            ps.setInt(1, idOrden);

            try (ResultSet rs = ps.executeQuery()) {

                while (rs.next()) {
                    documentos.add(construirDocumento(rs));
                }
            }
        }

        return documentos;
    }

    private DocumentoRespaldo construirDocumento(ResultSet rs)
            throws SQLException {

        return new DocumentoRespaldo(
                rs.getInt("id_documento"),
                rs.getInt("id_orden"),
                rs.getString("nombre_archivo"),
                rs.getBytes("archivo"),
                rs.getBytes("hash_documento"),
                rs.getInt("posicion")
        );
    }

    public List<DocumentoRespaldo> obtenerMetadatosDocumentos(
            Connection conexion, int idOrden) throws SQLException {

        List<DocumentoRespaldo> documentos = new ArrayList<>();

        String consulta = "SELECT id_documento, id_orden, "
                + "nombre_archivo, hash_documento, posicion "
                + "FROM documentos_respaldo "
                + "WHERE id_orden = ? ORDER BY posicion";

        try (PreparedStatement ps = conexion.prepareStatement(consulta)) {
            ps.setInt(1, idOrden);

            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    documentos.add(new DocumentoRespaldo(
                            rs.getInt("id_documento"),
                            rs.getInt("id_orden"),
                            rs.getString("nombre_archivo"),
                            null,
                            rs.getBytes("hash_documento"),
                            rs.getInt("posicion")));
                }
            }
        }

        return documentos;
    }

    public DocumentoRespaldo obtenerDocumentoAutorizado(
            Connection conexion,
            int idUsuario,
            int idDocumento,
            TipoConexion tipoConexion) throws SQLException {

        String filtro;

        switch (tipoConexion) {
            case SOLICITANTE:
                filtro = "o.id_solicitante = ?";
                break;

            case AUTORIZADOR:
                filtro = "(o.estado = 'PENDIENTE' "
                        + "OR o.id_autorizador = ?) "
                        + "AND o.id_solicitante <> ?";
                break;

            default:
                throw new IllegalArgumentException(
                        "Tipo de conexión no permitido.");
        }

        String consulta = "SELECT d.* "
                + "FROM documentos_respaldo d "
                + "INNER JOIN ordenes o ON o.id_orden = d.id_orden "
                + "WHERE d.id_documento = ? AND " + filtro;

        try (PreparedStatement ps = conexion.prepareStatement(consulta)) {
            ps.setInt(1, idDocumento);
            ps.setInt(2, idUsuario);

            if (tipoConexion == TipoConexion.AUTORIZADOR) {
                ps.setInt(3, idUsuario);
            }

            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? construirDocumento(rs) : null;
            }
        }
    }
}
