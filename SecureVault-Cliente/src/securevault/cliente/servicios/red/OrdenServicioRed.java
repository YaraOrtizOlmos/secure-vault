package securevault.cliente.servicios.red;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import java.math.BigDecimal;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorServicioException;
import securevault.cliente.modelos.DocumentoRespaldoDTO;
import securevault.cliente.modelos.OrdenFinancieraDTO;
import securevault.cliente.modelos.PreparacionEvaluacionDTO;
import securevault.cliente.modelos.PreparacionOrdenDTO;
import securevault.cliente.servicios.IOrdenServicio;
import static securevault.cliente.servicios.red.ProtocoloServicio.*;

public class OrdenServicioRed implements IOrdenServicio {
    private static final DateTimeFormatter FORMATO_FECHA =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());
    private final ProtocoloServicio protocolo;

    public OrdenServicioRed() {
        this(new ClienteSocket()::enviarSolicitud);
    }

    OrdenServicioRed(Transporte transporte) {
        protocolo = new ProtocoloServicio(transporte);
    }

    @Override
    public PreparacionOrdenDTO prepararRegistroOrden(String token)
            throws ErrorConexionException, ErrorServicioException {
        JsonObject datos = protocolo.solicitar(Operacion.PREPARAR_REGISTRO_ORDEN,
                token, null, CodigosRespuesta.REGISTRO_PREPARADO);
        return new PreparacionOrdenDTO(texto(datos, "folio", false),
                numero(datos, "fechaRegistroEpochMillis", false));
    }

    @Override
    public void registrarOrden(OrdenFinancieraDTO orden, String token)
            throws ErrorConexionException, ErrorServicioException {
        JsonObject datos = new JsonObject();
        datos.addProperty("folio", orden.getFolio());
        datos.addProperty("fechaRegistroEpochMillis", orden.getFechaRegistroEpochMillis());
        datos.addProperty("monto", orden.getMonto().setScale(2, java.math.RoundingMode.UNNECESSARY).toPlainString());
        datos.addProperty("beneficiario", orden.getBeneficiario());
        datos.addProperty("descripcion", orden.getDescripcion());
        datos.addProperty("firmaSolicitante", Base64.getEncoder().encodeToString(orden.getFirmaSolicitante()));
        JsonArray documentos = new JsonArray();
        for (DocumentoRespaldoDTO doc : orden.getDocumentos()) {
            JsonObject documento = new JsonObject();
            documento.addProperty("nombreArchivo", doc.getNombreArchivo());
            documento.addProperty("posicion", doc.getPosicion());
            documento.addProperty("archivo", Base64.getEncoder().encodeToString(doc.getArchivo()));
            documentos.add(documento);
        }
        datos.add("documentos", documentos);
        protocolo.solicitar(Operacion.REGISTRAR_ORDEN, token, datos, CodigosRespuesta.ORDEN_REGISTRADA);
    }

    @Override
    public List<OrdenFinancieraDTO> consultarMisSolicitudes(String token)
            throws ErrorConexionException, ErrorServicioException {
        return consultarOrdenes(Operacion.CONSULTAR_MIS_SOLICITUDES, token);
    }

    @Override
    public List<OrdenFinancieraDTO> consultarOrdenesPendientes(String token)
            throws ErrorConexionException, ErrorServicioException {
        return consultarOrdenes(Operacion.CONSULTAR_ORDENES_PENDIENTES, token);
    }

    private List<OrdenFinancieraDTO> consultarOrdenes(Operacion operacion, String token)
            throws ErrorConexionException, ErrorServicioException {
        JsonObject datos = protocolo.solicitar(operacion, token, null, CodigosRespuesta.CONSULTA_EXITOSA);
        List<OrdenFinancieraDTO> ordenes = new ArrayList<>();
        for (JsonElement elemento : arreglo(datos, "ordenes")) {
            ordenes.add(convertirOrden(objeto(elemento), false));
        }
        return ordenes;
    }

    @Override
    public OrdenFinancieraDTO consultarDetalleOrden(int idOrden, String token)
            throws ErrorConexionException, ErrorServicioException {
        JsonObject datos = new JsonObject();
        datos.addProperty("idOrden", idOrden);
        JsonObject respuesta = protocolo.solicitar(Operacion.CONSULTAR_DETALLE_ORDEN,
                token, datos, CodigosRespuesta.CONSULTA_EXITOSA);
        OrdenFinancieraDTO orden = convertirOrden(objeto(campo(respuesta, "orden")), true);
        if (orden.getIdOrden() != idOrden) {
            throw invalida();
        }
        return orden;
    }

    @Override
    public String iniciarEvaluacionOrden(int idOrden, String decision, String token)
            throws ErrorConexionException, ErrorServicioException {
        JsonObject datos = new JsonObject();
        datos.addProperty("idOrden", idOrden);
        datos.addProperty("decision", decision);
        JsonObject respuesta = protocolo.solicitar(Operacion.INICIAR_EVALUACION_ORDEN,
                token, datos, CodigosRespuesta.MFA_REQUERIDO);
        return texto(respuesta, "idVerificacion", false);
    }

    @Override
    public PreparacionEvaluacionDTO confirmarMfaEvaluacion(String idVerificacion,
            char[] codigo, String token) throws ErrorConexionException, ErrorServicioException {
        try {
            JsonObject datos = new JsonObject();
            datos.addProperty("idVerificacion", idVerificacion);
            datos.addProperty("codigo", new String(codigo));
            JsonObject respuesta = protocolo.solicitar(Operacion.CONFIRMAR_MFA_EVALUACION,
                    token, datos, CodigosRespuesta.EVALUACION_PREPARADA);
            String decision = texto(respuesta, "decision", false);
            if (!"APROBADA".equals(decision) && !"RECHAZADA".equals(decision)) {
                throw invalida();
            }
            return new PreparacionEvaluacionDTO(id(respuesta, "idOrden", false), decision,
                    numero(respuesta, "fechaEvaluacionEpochMillis", false));
        } finally {
            Arrays.fill(codigo, '\0');
        }
    }

    @Override
    public String reenviarMfaEvaluacion(String idVerificacion, String token)
            throws ErrorConexionException, ErrorServicioException {
        JsonObject datos = new JsonObject();
        datos.addProperty("idVerificacion", idVerificacion);
        JsonObject respuesta = protocolo.solicitar(Operacion.REENVIAR_MFA_EVALUACION,
                token, datos, CodigosRespuesta.CODIGO_REENVIADO);
        return texto(respuesta, "idVerificacion", false);
    }

    @Override
    public void registrarEvaluacionOrden(int idOrden, String decision,
            long fechaEvaluacionEpochMillis, byte[] firmaAutorizador, String token)
            throws ErrorConexionException, ErrorServicioException {
        JsonObject datos = new JsonObject();
        datos.addProperty("idOrden", idOrden);
        datos.addProperty("decision", decision);
        datos.addProperty("fechaEvaluacionEpochMillis", fechaEvaluacionEpochMillis);
        datos.addProperty("firmaAutorizador", Base64.getEncoder().encodeToString(firmaAutorizador));
        protocolo.solicitar(Operacion.REGISTRAR_EVALUACION_ORDEN,
                token, datos, "APROBADA".equals(decision)
                        ? CodigosRespuesta.ORDEN_APROBADA : CodigosRespuesta.ORDEN_RECHAZADA);
    }

    @Override
    public byte[] descargarDocumento(int idDocumento, String token)
            throws ErrorConexionException, ErrorServicioException {
        JsonObject datos = new JsonObject();
        datos.addProperty("idDocumento", idDocumento);
        byte[] archivo = bytes(protocolo.solicitar(Operacion.DESCARGAR_DOCUMENTO,
                token, datos, CodigosRespuesta.CONSULTA_EXITOSA), "archivo", false);
        if (archivo.length == 0 || archivo.length > 5 * 1024 * 1024) {
            throw invalida();
        }
        return archivo;
    }

    private OrdenFinancieraDTO convertirOrden(JsonObject datos, boolean detalle)
            throws ErrorConexionException {
        OrdenFinancieraDTO orden = new OrdenFinancieraDTO();
        orden.setIdOrden(id(datos, "idOrden", false));
        orden.setIdSolicitante(id(datos, "idSolicitante", false));
        orden.setIdAutorizador(id(datos, "idAutorizador", true));
        orden.setFolio(texto(datos, "folio", false));
        long registro = numero(datos, "fechaRegistroEpochMillis", false);
        long evaluacion = numero(datos, "fechaEvaluacionEpochMillis", true);
        orden.setFechaRegistroEpochMillis(registro);
        orden.setFechaRegistro(FORMATO_FECHA.format(Instant.ofEpochMilli(registro)));
        orden.setFechaEvaluacionEpochMillis(evaluacion);
        orden.setFechaEvaluacion(evaluacion == 0 ? null :
                FORMATO_FECHA.format(Instant.ofEpochMilli(evaluacion)));
        try {
            orden.setMonto(new BigDecimal(texto(datos, "monto", false)));
        } catch (NumberFormatException ex) {
            throw new ErrorConexionException("Monto inválido del servidor.", ex);
        }
        orden.setBeneficiario(texto(datos, "beneficiario", false));
        orden.setDescripcion(texto(datos, "descripcion", false));
        orden.setEstado(texto(datos, "estado", false));
        orden.setNombreSolicitante(texto(datos, "nombreSolicitante", true));
        orden.setNombreAutorizador(texto(datos, "nombreAutorizador", true));
        if (!detalle) {
            orden.setDocumentos(null); // El resumen no contiene documentos.
            return orden;
        }
        orden.setFirmaSolicitante(bytes(datos, "firmaSolicitante", true));
        orden.setFirmaAutorizador(bytes(datos, "firmaAutorizador", true));
        List<DocumentoRespaldoDTO> documentos = new ArrayList<>();
        for (JsonElement elemento : arreglo(datos, "documentos")) {
            JsonObject doc = objeto(elemento);
            DocumentoRespaldoDTO dto = new DocumentoRespaldoDTO();
            dto.setIdDocumento(id(doc, "idDocumento", false));
            dto.setIdOrden(id(doc, "idOrden", false));
            if (dto.getIdOrden() != orden.getIdOrden()) {
                throw invalida();
            }
            String nombre = texto(doc, "nombreArchivo", false);
            dto.setNombreArchivo(nombre);
            int punto = nombre.lastIndexOf('.');
            dto.setFormato(punto < 0 ? "" : nombre.substring(punto + 1).toUpperCase(Locale.ROOT));
            dto.setPosicion(id(doc, "posicion", false));
            dto.setHashDocumento(bytes(doc, "hashDocumento", true));
            documentos.add(dto);
        }
        orden.setDocumentos(documentos);
        return orden;
    }
}
