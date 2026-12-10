package securevault.serverproxy.server.servicios;

import java.math.BigDecimal;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import javax.crypto.AEADBadTagException;
import securevault.serverproxy.server.modelos.OrdenDescifrada;
import securevault.serverproxy.server.modelos.DocumentoRespaldo;
import securevault.serverproxy.server.modelos.Orden;
import securevault.serverproxy.server.persistencia.ConexionBD;
import securevault.serverproxy.server.persistencia.TipoConexion;
import securevault.serverproxy.server.persistencia.dao.DocumentoRespaldoDAO;
import securevault.serverproxy.server.persistencia.dao.OrdenDAO;
import securevault.serverproxy.server.persistencia.dao.UsuarioDAO;
import securevault.serverproxy.server.seguridad.CifradoDatosUtil;
import securevault.serverproxy.server.seguridad.FirmaDigitalUtil;

public final class ServicioConsultaOrden {

    private final OrdenDAO ordenDAO;
    private final DocumentoRespaldoDAO documentoDAO;
    private final UsuarioDAO usuarioDAO;
    private final CifradoDatosUtil cifradoDatos;

    public ServicioConsultaOrden(CifradoDatosUtil cifradoDatos) {
        this.ordenDAO = new OrdenDAO();
        this.documentoDAO = new DocumentoRespaldoDAO();
        this.usuarioDAO = new UsuarioDAO();
        this.cifradoDatos = cifradoDatos;
    }

    public List<OrdenDescifrada> consultarMisSolicitudes(int idSolicitante)
            throws SQLException, GeneralSecurityException {

        List<Orden> ordenes =
                ordenDAO.obtenerOrdenesSolicitante(idSolicitante);

        return descifrarOrdenes(ordenes);
    }

    public List<OrdenDescifrada> consultarOrdenesPendientes(int idAutorizador)
            throws SQLException, GeneralSecurityException {

        List<Orden> ordenes = ordenDAO.obtenerOrdenesPendientes();

        ordenes.removeIf(orden ->
                orden.getIdSolicitante() == idAutorizador);

        return descifrarOrdenes(ordenes);
    }

    public OrdenDescifrada consultarDetalleOrden(
            int idUsuario, int idOrden, TipoConexion tipoConexion)
            throws SQLException, GeneralSecurityException {

        try (Connection conexion = ConexionBD.abrir(tipoConexion)) {
            Orden orden = ordenDAO.obtenerOrdenAutorizada(
                    conexion, idUsuario, idOrden, tipoConexion);

            return orden == null ? null : descifrarOrden(orden);
        }
    }

    public List<DocumentoRespaldo> consultarDocumentos(
            int idUsuario, int idOrden, TipoConexion tipoConexion)
            throws SQLException {

        try (Connection conexion = ConexionBD.abrir(tipoConexion)) {
            Orden orden = ordenDAO.obtenerOrdenAutorizada(
                    conexion, idUsuario, idOrden, tipoConexion);

            if (orden == null) {
                return null;
            }

            return documentoDAO.obtenerMetadatosDocumentos(
                    conexion, idOrden);
        }
    }

    public DocumentoRespaldo descargarDocumento(
            int idUsuario, int idDocumento, TipoConexion tipoConexion)
            throws SQLException, GeneralSecurityException {

        try (Connection conexion = ConexionBD.abrir(tipoConexion)) {

            DocumentoRespaldo documento =
                    documentoDAO.obtenerDocumentoAutorizado(
                            conexion, idUsuario, idDocumento, tipoConexion);

            if (documento == null) {
                return null;
            }

            Orden orden = ordenDAO.obtenerOrdenAutorizada(
                    conexion, idUsuario,
                    documento.getIdOrden(), tipoConexion);

            if (orden == null) {
                return null;
            }

            DocumentoRespaldo documentoDescifrado;
            try {
                documentoDescifrado = descifrarDocumento(orden.getFolio(), documento);
            } catch (AEADBadTagException | IllegalArgumentException ex) {
                documentoDescifrado = null;
            }

            // null del método significa no encontrado; metadatos sin archivo
            // significan alteración de un documento existente y autorizado.
            return documentoDescifrado != null ? documentoDescifrado
                    : new DocumentoRespaldo(documento.getIdDocumento(),
                            documento.getIdOrden(), documento.getNombreArchivo(),
                            null, documento.getHashDocumento(), documento.getPosicion());
        }
    }

    public OrdenDescifrada descifrarOrden(Orden orden)
            throws GeneralSecurityException{

        String folio = orden.getFolio();

        String monto = cifradoDatos.descifrarCampo(
                folio, "MONTO", orden.getMontoCifrado());

        String beneficiario = cifradoDatos.descifrarCampo(
                folio, "BENEFICIARIO", orden.getBeneficiarioCifrado());

        String descripcion = cifradoDatos.descifrarCampo(
                folio, "DESCRIPCION", orden.getDescripcionCifrada());

        return new OrdenDescifrada(
                orden, new BigDecimal(monto), beneficiario, descripcion);
    }

    public DocumentoRespaldo descifrarDocumento(
            String folio, DocumentoRespaldo documento)
            throws GeneralSecurityException {

        byte[] archivo = cifradoDatos.descifrar(
                documento.getArchivo(),
                CifradoDatosUtil.construirContextoDocumento(
                        folio, documento.getPosicion()));

        byte[] hashCalculado = FirmaDigitalUtil.calcularSha256(archivo);
        byte[] hashAlmacenado = documento.getHashDocumento();

        if (hashAlmacenado == null
                || !MessageDigest.isEqual(hashCalculado, hashAlmacenado)) {
            return null;
        }

        return new DocumentoRespaldo(
                documento.getIdDocumento(),
                documento.getIdOrden(),
                documento.getNombreArchivo(),
                archivo,
                hashAlmacenado,
                documento.getPosicion());
    }

    private List<OrdenDescifrada> descifrarOrdenes(List<Orden> ordenes)
            throws GeneralSecurityException {

        List<OrdenDescifrada> datosOrdenes = new ArrayList<>();

        for (Orden orden : ordenes) {
            datosOrdenes.add(descifrarOrden(orden));
        }

        return datosOrdenes;
    }

    public String obtenerNombreUsuario(Connection conexion, int idUsuario)
            throws SQLException {
        return usuarioDAO.obtenerNombreCompletoUsuario(conexion, idUsuario);
    }
}