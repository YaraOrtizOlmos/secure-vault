package securevault.serverproxy.server.servicios;

import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import securevault.serverproxy.comunicacion.CodigosRespuesta;
import securevault.serverproxy.server.modelos.DocumentoRespaldo;
import securevault.serverproxy.server.modelos.Orden;
import securevault.serverproxy.server.modelos.TipoEventoSeguridad;
import securevault.serverproxy.server.persistencia.dao.EventoSeguridadDAO;
import java.security.MessageDigest;
import securevault.serverproxy.server.modelos.OperacionBitacora;
import securevault.serverproxy.server.modelos.PreparacionRegistroOrden;
import securevault.serverproxy.server.persistencia.ConexionBD;
import securevault.serverproxy.server.persistencia.TipoConexion;
import securevault.serverproxy.server.persistencia.dao.BitacoraSeguridadDAO;
import securevault.serverproxy.server.persistencia.dao.DocumentoRespaldoDAO;
import securevault.serverproxy.server.persistencia.dao.OrdenDAO;
import securevault.serverproxy.server.persistencia.dao.UsuarioDAO;
import securevault.serverproxy.server.seguridad.CifradoDatosUtil;
import securevault.serverproxy.server.seguridad.DatosCanonicosFirma;
import securevault.serverproxy.server.seguridad.FirmaDigitalUtil;
import securevault.serverproxy.server.seguridad.ValidadorOrden;

public final class ServicioOrden {

    private static final int VIGENCIA_PREPARACION_SEGUNDOS = 300;
    private static final int MAXIMO_PREPARACIONES = 1000;
    private static final int MAXIMO_INTENTOS_FOLIO = 100;
    private static final int LONGITUD_FOLIO = 4;

    private static final String CARACTERES_FOLIO =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    private final OrdenDAO ordenDAO;
    private final DocumentoRespaldoDAO documentoDAO;
    private final BitacoraSeguridadDAO bitacoraDAO;
    private final UsuarioDAO usuarioDAO;
    private final EventoSeguridadDAO eventoDAO = new EventoSeguridadDAO();

    private final CifradoDatosUtil cifradoDatos;
    private final SecureRandom generadorAleatorio;

    private final Map<Integer, PreparacionRegistroOrden> preparacionesRegistro;

    public ServicioOrden(CifradoDatosUtil cifradoDatos) {
        this.ordenDAO = new OrdenDAO();
        this.documentoDAO = new DocumentoRespaldoDAO();
        this.bitacoraDAO = new BitacoraSeguridadDAO();
        this.usuarioDAO = new UsuarioDAO();

        this.cifradoDatos = cifradoDatos;
        this.generadorAleatorio = new SecureRandom();

        this.preparacionesRegistro = new HashMap<>();
    }

    public PreparacionRegistroOrden prepararRegistroOrden(int idSolicitante)
            throws SQLException {

        eliminarPreparacionesExpiradas();

        if (!preparacionesRegistro.containsKey(idSolicitante)
                && preparacionesRegistro.size() >= MAXIMO_PREPARACIONES) {

            throw new IllegalStateException(
                    "Se alcanzó el límite de preparaciones pendientes.");
        }

        String folio = generarFolioDisponible();

        Instant fechaRegistro = Instant.now().truncatedTo(ChronoUnit.MILLIS);

        PreparacionRegistroOrden preparacion =
                new PreparacionRegistroOrden(
                        idSolicitante,
                        folio,
                        fechaRegistro,
                        fechaRegistro.plusSeconds(VIGENCIA_PREPARACION_SEGUNDOS));

        preparacionesRegistro.put(idSolicitante, preparacion);

        return preparacion;
    }

    public String registrarOrden(
            int idSolicitante,
            String folio,
            long fechaRegistroEpochMillis,
            BigDecimal monto,
            String beneficiario,
            String descripcion,
            byte[] firmaSolicitante,
            List<DocumentoRespaldo> documentos)
            throws SQLException, GeneralSecurityException, IOException {

        if (!ValidadorOrden.sonDatosValidos(monto, beneficiario, descripcion)) {
            return CodigosRespuesta.DATOS_ORDEN_INVALIDOS;
        }

        if (!ValidadorOrden.sonDocumentosValidos(documentos)) {
            return CodigosRespuesta.DOCUMENTO_INVALIDO;
        }

        if (!ValidadorOrden.esFirmaValida(firmaSolicitante)) {
            registrarFirmaInvalida(idSolicitante);
            return CodigosRespuesta.FIRMA_INVALIDA;
        }

        PreparacionRegistroOrden preparacion =
                consumirPreparacion(
                        idSolicitante,
                        folio,
                        fechaRegistroEpochMillis);

        if (preparacion == null) {
            return CodigosRespuesta.REGISTRO_INVALIDO;
        }

        List<DocumentoRespaldo> documentosConHash =
                calcularHashesDocumentos(documentos);

        byte[] datosCanonicos =
                DatosCanonicosFirma.construirDatosOrden(
                        idSolicitante,
                        preparacion.getFolio(),
                        preparacion.getFechaRegistro().toEpochMilli(),
                        monto,
                        beneficiario,
                        descripcion,
                        documentosConHash);

        String clavePublica =
                usuarioDAO.obtenerClavePublicaUsuario(
                        idSolicitante,
                        TipoConexion.AUTENTICACION);

        if (!FirmaDigitalUtil.verificarFirma(
                datosCanonicos, firmaSolicitante, clavePublica)) {
            registrarFirmaInvalida(idSolicitante);
            return CodigosRespuesta.FIRMA_INVALIDA;
        }

        byte[] hashOperacion = FirmaDigitalUtil.calcularSha256(datosCanonicos);

        persistirOrden(
                preparacion,
                monto,
                beneficiario,
                descripcion,
                firmaSolicitante,
                documentosConHash,
                hashOperacion);

        return CodigosRespuesta.ORDEN_REGISTRADA;
    }

    private void persistirOrden(
            PreparacionRegistroOrden preparacion,
            BigDecimal monto,
            String beneficiario,
            String descripcion,
            byte[] firmaSolicitante,
            List<DocumentoRespaldo> documentos,
            byte[] hashOperacion)
            throws SQLException, GeneralSecurityException {

        String folio = preparacion.getFolio();

        String montoCanonico = monto
                .setScale(2, RoundingMode.UNNECESSARY).toPlainString();

        byte[] montoCifrado = cifrarCampo(folio, "MONTO", montoCanonico);
        byte[] beneficiarioCifrado = cifrarCampo(folio, "BENEFICIARIO", beneficiario);
        byte[] descripcionCifrada = cifrarCampo(folio, "DESCRIPCION", descripcion);
        List<DocumentoRespaldo> documentosCifrados = cifrarDocumentos(folio, documentos);

        boolean confirmacionIniciada = false;
        try (Connection conexion = ConexionBD.abrir(TipoConexion.SOLICITANTE)) {
            conexion.setAutoCommit(false);

            try {
                int idOrden = ordenDAO.registrarOrden(
                        conexion,
                        preparacion.getIdSolicitante(),
                        preparacion.getFechaRegistro(),
                        folio,
                        montoCifrado,
                        beneficiarioCifrado,
                        descripcionCifrada,
                        firmaSolicitante);

                registrarDocumentos(conexion, idOrden, documentosCifrados);

                if (!bitacoraDAO.registrarOperacion(
                        conexion,
                        idOrden,
                        OperacionBitacora.CREACION,
                        hashOperacion)) {

                    throw new SQLException(
                            "No se pudo registrar la operación "
                            + "en la bitácora.");
                }

                confirmacionIniciada = true;
                conexion.commit();
            } catch (SQLException | RuntimeException ex) {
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
            // La misma transacción contiene la orden, sus documentos y la bitácora.
            // No repetir el INSERT si no se conoce el resultado del commit.
            try {
                Orden registrada = ordenDAO.obtenerOrdenSolicitantePorFolio(
                        preparacion.getIdSolicitante(), folio);
                if (registrada == null
                        || !preparacion.getFechaRegistro().equals(registrada.getFechaRegistro())
                        || !MessageDigest.isEqual(firmaSolicitante, registrada.getFirmaSolicitante())
                        || !MessageDigest.isEqual(montoCifrado, registrada.getMontoCifrado())
                        || !MessageDigest.isEqual(beneficiarioCifrado, registrada.getBeneficiarioCifrado())
                        || !MessageDigest.isEqual(descripcionCifrada, registrada.getDescripcionCifrada())) {
                    throw ex;
                }
            } catch (SQLException errorConsulta) {
                if (errorConsulta != ex) {
                    ex.addSuppressed(errorConsulta);
                }
                throw ex;
            }
        }
    }

    private void registrarFirmaInvalida(int idSolicitante) throws SQLException {
        eventoDAO.registrarEvento(idSolicitante, null, TipoEventoSeguridad.FIRMA_INVALIDA,
                "La firma de registro no es válida.", TipoConexion.AUTENTICACION);
    }

    private void registrarDocumentos(
            Connection conexion,
            int idOrden,
            List<DocumentoRespaldo> documentos)
            throws SQLException {

        for (DocumentoRespaldo documento : documentos) {
            boolean registrado = documentoDAO.registrarDocumento(
                    conexion,
                    idOrden,
                    documento.getNombreArchivo(),
                    documento.getArchivo(),
                    documento.getHashDocumento(),
                    documento.getPosicion());

            if (!registrado) {
                throw new SQLException(
                        "No se pudo registrar un documento de respaldo.");
            }
        }
    }

    private List<DocumentoRespaldo> calcularHashesDocumentos(
            List<DocumentoRespaldo> documentos)
            throws GeneralSecurityException {

        List<DocumentoRespaldo> documentosConHash =
                new ArrayList<>();

        for (DocumentoRespaldo documento : documentos) {

            byte[] archivo = documento.getArchivo();
            byte[] hash = FirmaDigitalUtil.calcularSha256(archivo);

            documentosConHash.add(new DocumentoRespaldo(
                    documento.getNombreArchivo(),
                    archivo,
                    hash,
                    documento.getPosicion()));
        }

        return documentosConHash;
    }

    private List<DocumentoRespaldo> cifrarDocumentos(
            String folio,
            List<DocumentoRespaldo> documentos)
            throws GeneralSecurityException {

        List<DocumentoRespaldo> documentosCifrados =
                new ArrayList<>();

        for (DocumentoRespaldo documento : documentos) {

            byte[] archivoCifrado = cifradoDatos.cifrar(
                    documento.getArchivo(),
                    CifradoDatosUtil.construirContextoDocumento(
                            folio, documento.getPosicion()));

            documentosCifrados.add(new DocumentoRespaldo(
                    documento.getNombreArchivo(),
                    archivoCifrado,
                    documento.getHashDocumento(),
                    documento.getPosicion()));
        }

        return documentosCifrados;
    }

    private byte[] cifrarCampo(
            String folio, String campo, String valor)
            throws GeneralSecurityException {

        return cifradoDatos.cifrar(
                valor.getBytes(StandardCharsets.UTF_8),
                CifradoDatosUtil.construirContextoCampo(folio, campo));
    }

    private PreparacionRegistroOrden consumirPreparacion(
            int idSolicitante,
            String folio,
            long fechaRegistroEpochMillis) {

        eliminarPreparacionesExpiradas();

        PreparacionRegistroOrden preparacion = preparacionesRegistro.get(idSolicitante);

        if (preparacion == null
                || !preparacion.getFolio().equals(folio)
                || preparacion.getFechaRegistro().toEpochMilli()
                != fechaRegistroEpochMillis) {
            return null;
        }

        preparacionesRegistro.remove(idSolicitante);

        return preparacion;
    }

    private String generarFolioDisponible() throws SQLException {

        for (int intento = 0; intento < MAXIMO_INTENTOS_FOLIO; intento++) {
            StringBuilder folio = new StringBuilder(LONGITUD_FOLIO);

            for (int posicion = 0; posicion < LONGITUD_FOLIO; posicion++) {
                int indice = generadorAleatorio.nextInt(CARACTERES_FOLIO.length());
                folio.append(CARACTERES_FOLIO.charAt(indice));
            }

            String folioGenerado = folio.toString();

            if (!estaFolioReservado(folioGenerado)
                    && !ordenDAO.existeFolio(folioGenerado)) {
                return folioGenerado;
            }
        }

        throw new IllegalStateException(
                "No fue posible generar un folio disponible.");
    }

    private boolean estaFolioReservado(String folio) {

        for (PreparacionRegistroOrden preparacion
                : preparacionesRegistro.values()) {

            if (preparacion.getFolio().equals(folio)) {
                return true;
            }
        }

        return false;
    }

    private void eliminarPreparacionesExpiradas() {

        Instant fechaActual = Instant.now();

        preparacionesRegistro.values().removeIf(
                preparacion -> preparacion.haExpirado(fechaActual));
    }
}