package securevault.cliente.servicios.mock;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.time.Year;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import securevault.cliente.excepciones.CredencialesInvalidasException;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorIntegridadException;
import securevault.cliente.modelos.DocumentoRespaldoDTO;
import securevault.cliente.modelos.OrdenFinancieraDTO;
import securevault.cliente.modelos.PreparacionEvaluacionDTO;
import securevault.cliente.modelos.PreparacionOrdenDTO;
import securevault.cliente.seguridad.FirmaDigitalUtil;
import securevault.cliente.servicios.IOrdenServicio;

public class OrdenServicioMock implements IOrdenServicio {

    private static final String ESTADO_PENDIENTE = "PENDIENTE";
    private static final String ESTADO_APROBADA = "APROBADA";
    private static final String ESTADO_RECHAZADA = "RECHAZADA";
    private static final String CODIGO_MFA_PRUEBA = "123456";
    private static final long VIGENCIA_MFA_MS = 180000L;
    private static final int MINIMO_DOCUMENTOS = 1;
    private static final int MAXIMO_DOCUMENTOS = 5;
    private static final int ID_AUTORIZADOR_MOCK = 5;
    private static final String NOMBRE_AUTORIZADOR_MOCK = "sebastianba01";
    private static final DateTimeFormatter FORMATO_FECHA =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
                    .withZone(ZoneId.systemDefault());

    // Almacenamiento compartido en memoria para probar flujo entre roles
    private static final List<OrdenFinancieraDTO> ORDENES = new ArrayList<>();
    private static final Map<String, VerificacionPendiente> VERIFICACIONES =
            new HashMap<>();
    private static int siguienteIdOrden = 1;
    private static int siguienteIdDocumento = 1;
    private static boolean datosInicializados = false;

    public OrdenServicioMock() {
        inicializarDatosPrueba();
    }

    @Override
    public PreparacionOrdenDTO prepararRegistroOrden(String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException {

        validarToken(tokenAcceso);
        int consecutivo = siguienteIdOrden;
        String folio = String.format(
                "ORD-%d-%04d",
                Year.now().getValue(),
                consecutivo);
        long fechaRegistroEpochMillis = System.currentTimeMillis();

        return new PreparacionOrdenDTO(folio, fechaRegistroEpochMillis);
    }

    @Override
    public void registrarOrden(OrdenFinancieraDTO orden, String tokenAcceso)
            throws ErrorIntegridadException,
            ErrorBaseDatosException,
            ErrorConexionException {

        validarToken(tokenAcceso);

        if (orden == null) {
            throw new ErrorBaseDatosException(
                    "Los datos de la orden son obligatorios.");
        }

        if (orden.getFirmaSolicitante() == null
                || orden.getFirmaSolicitante().length == 0) {
            throw new ErrorIntegridadException(
                    "La orden financiera no contiene firma digital válida.");
        }

        List<DocumentoRespaldoDTO> documentos = orden.getDocumentos();
        if (documentos == null
                || documentos.size() < MINIMO_DOCUMENTOS
                || documentos.size() > MAXIMO_DOCUMENTOS) {
            throw new ErrorBaseDatosException(
                    "La orden debe contener entre 1 y 5 documentos.");
        }

        OrdenFinancieraDTO nuevaOrden = copiarOrden(orden);
        int idAsignado = siguienteIdOrden++;
        nuevaOrden.setIdOrden(idAsignado);
        nuevaOrden.setEstado(ESTADO_PENDIENTE);

        long fechaEpoch = nuevaOrden.getFechaRegistroEpochMillis();
        if (fechaEpoch <= 0) {
            fechaEpoch = System.currentTimeMillis();
            nuevaOrden.setFechaRegistroEpochMillis(fechaEpoch);
        }
        nuevaOrden.setFechaRegistro(formatearFecha(fechaEpoch));

        List<DocumentoRespaldoDTO> documentosGuardados = new ArrayList<>();
        int posicion = 1;
        for (DocumentoRespaldoDTO documento : documentos) {
            DocumentoRespaldoDTO copiaDoc = copiarDocumento(documento);
            copiaDoc.setIdDocumento(siguienteIdDocumento++);
            copiaDoc.setIdOrden(idAsignado);
            copiaDoc.setPosicion(posicion++);
            documentosGuardados.add(copiaDoc);
        }
        nuevaOrden.setDocumentos(documentosGuardados);

        ORDENES.add(0, nuevaOrden);
    }

    @Override
    public List<OrdenFinancieraDTO> consultarMisSolicitudes(String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException {

        validarToken(tokenAcceso);
        List<OrdenFinancieraDTO> resultado = new ArrayList<>();

        for (OrdenFinancieraDTO orden : ORDENES) {
            resultado.add(copiarOrden(orden));
        }
        return resultado;
    }

    @Override
    public List<OrdenFinancieraDTO> consultarOrdenesPendientes(
            String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException {

        validarToken(tokenAcceso);
        List<OrdenFinancieraDTO> pendientes = new ArrayList<>();

        for (OrdenFinancieraDTO orden : ORDENES) {
            if (ESTADO_PENDIENTE.equalsIgnoreCase(orden.getEstado())) {
                pendientes.add(copiarOrden(orden));
            }
        }
        return pendientes;
    }

    @Override
    public OrdenFinancieraDTO consultarDetalleOrden(
            int idOrden,
            String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException {

        validarToken(tokenAcceso);
        OrdenFinancieraDTO encontrada = buscarOrdenPorId(idOrden);

        if (encontrada == null) {
            throw new ErrorBaseDatosException(
                    "No se encontró la orden financiera solicitada.");
        }
        return copiarOrden(encontrada);
    }

    @Override
    public String iniciarEvaluacionOrden(
            int idOrden,
            String decision,
            String tokenAcceso)
            throws ErrorIntegridadException,
            ErrorBaseDatosException,
            ErrorConexionException {

        validarToken(tokenAcceso);
        validarDecision(decision);
        OrdenFinancieraDTO orden = buscarOrdenPorId(idOrden);

        if (orden == null) {
            throw new ErrorBaseDatosException(
                    "No se encontró la orden financiera seleccionada.");
        }

        if (!ESTADO_PENDIENTE.equalsIgnoreCase(orden.getEstado())) {
            throw new ErrorBaseDatosException(
                    "La orden financiera ya fue evaluada previamente.");
        }

        if (orden.getFirmaSolicitante() == null
                || orden.getFirmaSolicitante().length == 0) {
            throw new ErrorIntegridadException(
                    "Se detectó un problema de integridad en la solicitud.");
        }

        String idVerificacion = UUID.randomUUID().toString();
        long expiracion = System.currentTimeMillis() + VIGENCIA_MFA_MS;
        VERIFICACIONES.put(
                idVerificacion,
                new VerificacionPendiente(
                        idOrden,
                        decision,
                        CODIGO_MFA_PRUEBA.toCharArray(),
                        expiracion));

        System.out.println("[MOCK MFA EVALUACIÓN] Código generado para orden "
                + orden.getFolio() + ": " + CODIGO_MFA_PRUEBA);
        return idVerificacion;
    }

    @Override
    public PreparacionEvaluacionDTO confirmarMfaEvaluacion(
            String idVerificacion,
            char[] codigo,
            String tokenAcceso)
            throws CredencialesInvalidasException,
            ErrorBaseDatosException,
            ErrorConexionException {

        validarToken(tokenAcceso);
        VerificacionPendiente verificacion = VERIFICACIONES.get(idVerificacion);

        if (verificacion == null || verificacion.usado) {
            throw new CredencialesInvalidasException(
                    "El código que ingresaste no es válido o ya venció.");
        }

        if (System.currentTimeMillis() > verificacion.expiracionEpochMillis) {
            VERIFICACIONES.remove(idVerificacion);
            throw new CredencialesInvalidasException(
                    "El código que ingresaste no es válido o ya venció.");
        }

        if (codigo == null || !Arrays.equals(verificacion.codigo, codigo)) {
            throw new CredencialesInvalidasException(
                    "El código ingresado no es correcto. Intente nuevamente.");
        }

        verificacion.usado = true;
        Arrays.fill(verificacion.codigo, '\0');

        return new PreparacionEvaluacionDTO(
                verificacion.idOrden,
                verificacion.decision,
                System.currentTimeMillis());
    }

    @Override
    public String reenviarMfaEvaluacion(
            String idVerificacion,
            String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException {

        validarToken(tokenAcceso);
        VerificacionPendiente anterior = VERIFICACIONES.remove(idVerificacion);

        if (anterior == null) {
            throw new ErrorBaseDatosException(
                    "No existe una verificación activa para reenviar.");
        }

        Arrays.fill(anterior.codigo, '\0');
        String nuevoId = UUID.randomUUID().toString();
        long nuevaExpiracion = System.currentTimeMillis() + VIGENCIA_MFA_MS;

        VERIFICACIONES.put(
                nuevoId,
                new VerificacionPendiente(
                        anterior.idOrden,
                        anterior.decision,
                        CODIGO_MFA_PRUEBA.toCharArray(),
                        nuevaExpiracion));

        System.out.println("[MOCK MFA EVALUACIÓN] Código reenviado: "
                + CODIGO_MFA_PRUEBA);
        return nuevoId;
    }

    @Override
    public void registrarEvaluacionOrden(
            int idOrden,
            String decision,
            long fechaEvaluacionEpochMillis,
            byte[] firmaAutorizador,
            String tokenAcceso)
            throws ErrorIntegridadException,
            ErrorBaseDatosException,
            ErrorConexionException {

        validarToken(tokenAcceso);
        validarDecision(decision);
        OrdenFinancieraDTO orden = buscarOrdenPorId(idOrden);

        if (orden == null) {
            throw new ErrorBaseDatosException(
                    "No se encontró la orden financiera para evaluar.");
        }

        if (!ESTADO_PENDIENTE.equalsIgnoreCase(orden.getEstado())) {
            throw new ErrorBaseDatosException(
                    "La orden financiera ya no está en estado Pendiente.");
        }

        if (firmaAutorizador == null || firmaAutorizador.length == 0) {
            throw new ErrorIntegridadException(
                    "La firma digital del autorizador es obligatoria.");
        }

        orden.setEstado(decision.toUpperCase());
        orden.setFechaEvaluacionEpochMillis(fechaEvaluacionEpochMillis);
        orden.setFechaEvaluacion(formatearFecha(fechaEvaluacionEpochMillis));
        orden.setFirmaAutorizador(
                Arrays.copyOf(firmaAutorizador, firmaAutorizador.length));
        orden.setIdAutorizador(ID_AUTORIZADOR_MOCK);
        orden.setNombreAutorizador(NOMBRE_AUTORIZADOR_MOCK);
    }

    @Override
    public byte[] descargarDocumento(int idDocumento, String tokenAcceso)
            throws ErrorBaseDatosException, ErrorConexionException {

        validarToken(tokenAcceso);

        for (OrdenFinancieraDTO orden : ORDENES) {
            if (orden.getDocumentos() == null) {
                continue;
            }
            for (DocumentoRespaldoDTO documento : orden.getDocumentos()) {
                if (documento.getIdDocumento() == idDocumento) {
                    byte[] archivo = documento.getArchivo();
                    if (archivo == null) {
                        return new byte[0];
                    }
                    return Arrays.copyOf(archivo, archivo.length);
                }
            }
        }

        throw new ErrorBaseDatosException(
                "No se encontró el documento de respaldo solicitado.");
    }

    private void inicializarDatosPrueba() {
        if (datosInicializados) {
            return;
        }
        datosInicializados = true;

        long ahora = System.currentTimeMillis();
        long haceDosDias = ahora - 172800000L;
        long haceUnDia = ahora - 86400000L;
        long haceTresHoras = ahora - 10800000L;

        ORDENES.add(crearOrdenPrueba(
                "ORD-2026-0003",
                haceTresHoras,
                0L,
                new BigDecimal("48500.00"),
                "Proveedora Industrial del Golfo S.A.",
                "Pago de renovación de licencias y soporte anual.",
                ESTADO_PENDIENTE,
                null,
                "factura_licencias.pdf",
                "PDF"));

        ORDENES.add(crearOrdenPrueba(
                "ORD-2026-0002",
                haceUnDia,
                haceTresHoras,
                new BigDecimal("12750.50"),
                "Servicios Logísticos Veracruz S. de R.L.",
                "Flete urgente de equipo de respaldo a sucursal.",
                ESTADO_RECHAZADA,
                NOMBRE_AUTORIZADOR_MOCK,
                "cotizacion_flete.pdf",
                "PDF"));

        ORDENES.add(crearOrdenPrueba(
                "ORD-2026-0001",
                haceDosDias,
                haceUnDia,
                new BigDecimal("25000.00"),
                "Sistemas y Redes del Sureste S.A.",
                "Adquisición de módulo HSM para entorno de pruebas.",
                ESTADO_APROBADA,
                NOMBRE_AUTORIZADOR_MOCK,
                "orden_compra_hsm.pdf",
                "PDF"));
    }

    private OrdenFinancieraDTO crearOrdenPrueba(
            String folio,
            long fechaRegistroEpoch,
            long fechaEvaluacionEpoch,
            BigDecimal monto,
            String beneficiario,
            String descripcion,
            String estado,
            String nombreAutorizador,
            String nombreDocumento,
            String formatoDocumento) {

        OrdenFinancieraDTO orden = new OrdenFinancieraDTO();
        int idOrden = siguienteIdOrden++;
        orden.setIdOrden(idOrden);
        orden.setFolio(folio);
        orden.setFechaRegistroEpochMillis(fechaRegistroEpoch);
        orden.setFechaRegistro(formatearFecha(fechaRegistroEpoch));
        orden.setMonto(monto);
        orden.setBeneficiario(beneficiario);
        orden.setDescripcion(descripcion);
        orden.setEstado(estado);
        orden.setIdSolicitante(1);
        orden.setNombreSolicitante("laurenciolo01");
        orden.setFirmaSolicitante(
                ("FIRMA_MOCK_" + folio).getBytes(StandardCharsets.UTF_8));

        if (fechaEvaluacionEpoch > 0) {
            orden.setFechaEvaluacionEpochMillis(fechaEvaluacionEpoch);
            orden.setFechaEvaluacion(formatearFecha(fechaEvaluacionEpoch));
            orden.setIdAutorizador(ID_AUTORIZADOR_MOCK);
            orden.setNombreAutorizador(nombreAutorizador);
            orden.setFirmaAutorizador(
                    ("FIRMA_AUTO_" + folio).getBytes(StandardCharsets.UTF_8));
        }

        byte[] contenido = ("Documento de prueba SecureVault: " + folio)
                .getBytes(StandardCharsets.UTF_8);
        DocumentoRespaldoDTO documento = new DocumentoRespaldoDTO(
                nombreDocumento,
                formatoDocumento,
                contenido,
                1);
        documento.setIdDocumento(siguienteIdDocumento++);
        documento.setIdOrden(idOrden);

        try {
            documento.setHashDocumento(
                    FirmaDigitalUtil.calcularSha256(contenido));
        } catch (GeneralSecurityException ex) {
            documento.setHashDocumento(new byte[32]);
        }

        List<DocumentoRespaldoDTO> listaDocumentos = new ArrayList<>();
        listaDocumentos.add(documento);
        orden.setDocumentos(listaDocumentos);

        return orden;
    }

    private void validarToken(String tokenAcceso)
            throws ErrorConexionException {

        if (tokenAcceso == null || tokenAcceso.trim().isEmpty()) {
            throw new ErrorConexionException(
                    "No existe una sesión activa válida.");
        }
    }

    private void validarDecision(String decision)
            throws ErrorBaseDatosException {

        if (!ESTADO_APROBADA.equals(decision)
                && !ESTADO_RECHAZADA.equals(decision)) {
            throw new ErrorBaseDatosException(
                    "La decisión de evaluación no es válida.");
        }
    }

    private OrdenFinancieraDTO buscarOrdenPorId(int idOrden) {
        for (OrdenFinancieraDTO orden : ORDENES) {
            if (orden.getIdOrden() == idOrden) {
                return orden;
            }
        }
        return null;
    }

    private String formatearFecha(long epochMillis) {
        return FORMATO_FECHA.format(Instant.ofEpochMilli(epochMillis));
    }

    private OrdenFinancieraDTO copiarOrden(OrdenFinancieraDTO origen) {
        OrdenFinancieraDTO copia = new OrdenFinancieraDTO();
        copia.setIdOrden(origen.getIdOrden());
        copia.setFolio(origen.getFolio());
        copia.setFechaRegistro(origen.getFechaRegistro());
        copia.setFechaEvaluacion(origen.getFechaEvaluacion());
        copia.setMonto(origen.getMonto());
        copia.setBeneficiario(origen.getBeneficiario());
        copia.setDescripcion(origen.getDescripcion());
        copia.setEstado(origen.getEstado());
        copia.setNombreSolicitante(origen.getNombreSolicitante());
        copia.setIdAutorizador(origen.getIdAutorizador());
        copia.setNombreAutorizador(origen.getNombreAutorizador());
        copia.setIdSolicitante(origen.getIdSolicitante());
        copia.setFechaRegistroEpochMillis(origen.getFechaRegistroEpochMillis());
        copia.setFechaEvaluacionEpochMillis(
                origen.getFechaEvaluacionEpochMillis());

        if (origen.getFirmaSolicitante() != null) {
            copia.setFirmaSolicitante(Arrays.copyOf(
                    origen.getFirmaSolicitante(),
                    origen.getFirmaSolicitante().length));
        }

        if (origen.getFirmaAutorizador() != null) {
            copia.setFirmaAutorizador(Arrays.copyOf(
                    origen.getFirmaAutorizador(),
                    origen.getFirmaAutorizador().length));
        }

        List<DocumentoRespaldoDTO> docsCopia = new ArrayList<>();
        if (origen.getDocumentos() != null) {
            for (DocumentoRespaldoDTO doc : origen.getDocumentos()) {
                docsCopia.add(copiarDocumento(doc));
            }
        }
        copia.setDocumentos(docsCopia);
        return copia;
    }

    private DocumentoRespaldoDTO copiarDocumento(DocumentoRespaldoDTO origen) {
        DocumentoRespaldoDTO copia = new DocumentoRespaldoDTO();
        copia.setIdDocumento(origen.getIdDocumento());
        copia.setIdOrden(origen.getIdOrden());
        copia.setNombreArchivo(origen.getNombreArchivo());
        copia.setFormato(origen.getFormato());
        copia.setPosicion(origen.getPosicion());

        if (origen.getArchivo() != null) {
            copia.setArchivo(Arrays.copyOf(
                    origen.getArchivo(),
                    origen.getArchivo().length));
        }

        if (origen.getHashDocumento() != null) {
            copia.setHashDocumento(Arrays.copyOf(
                    origen.getHashDocumento(),
                    origen.getHashDocumento().length));
        }
        return copia;
    }

    private static final class VerificacionPendiente {

        private final int idOrden;
        private final String decision;
        private final char[] codigo;
        private final long expiracionEpochMillis;
        private boolean usado;

        private VerificacionPendiente(
                int idOrden,
                String decision,
                char[] codigo,
                long expiracionEpochMillis) {

            this.idOrden = idOrden;
            this.decision = decision;
            this.codigo = codigo;
            this.expiracionEpochMillis = expiracionEpochMillis;
            this.usado = false;
        }
    }
}