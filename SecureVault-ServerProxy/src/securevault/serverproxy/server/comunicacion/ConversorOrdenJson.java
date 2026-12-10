package securevault.serverproxy.server.comunicacion;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import java.util.Base64;
import java.util.List;
import securevault.serverproxy.server.modelos.DocumentoRespaldo;
import securevault.serverproxy.server.modelos.Orden;
import securevault.serverproxy.server.modelos.OrdenDescifrada;

public final class ConversorOrdenJson {

    private ConversorOrdenJson() {
    }

    public static JsonObject convertirOrden(
            OrdenDescifrada ordenDescifrada,
            String nombreSolicitante,
            String nombreAutorizador) {

        Orden orden = ordenDescifrada.getOrden();

        JsonObject datos = new JsonObject();

        datos.addProperty("idOrden", orden.getIdOrden());
        datos.addProperty("idSolicitante", orden.getIdSolicitante());
        datos.addProperty("idAutorizador", orden.getIdAutorizador());
        datos.addProperty("folio", orden.getFolio());
        datos.addProperty("fechaRegistroEpochMillis",
                orden.getFechaRegistro().toEpochMilli());
        datos.addProperty("fechaEvaluacionEpochMillis",
                orden.getFechaEvaluacion() == null
                        ? null : orden.getFechaEvaluacion().toEpochMilli());

        datos.addProperty("monto",ordenDescifrada.getMonto().toPlainString());
        datos.addProperty("beneficiario",ordenDescifrada.getBeneficiario());
        datos.addProperty("descripcion",ordenDescifrada.getDescripcion());
        datos.addProperty("estado", orden.getEstado().name());
        datos.addProperty("nombreSolicitante", nombreSolicitante);
        datos.addProperty("nombreAutorizador", nombreAutorizador);

        return datos;
    }

    public static JsonObject convertirDetalleOrden(
            OrdenDescifrada ordenDescifrada,
            String nombreSolicitante,
            String nombreAutorizador,
            List<DocumentoRespaldo> documentos) {

        JsonObject datos = convertirOrden(
                ordenDescifrada, nombreSolicitante, nombreAutorizador);

        Orden orden = ordenDescifrada.getOrden();

        datos.addProperty("firmaSolicitante",
                convertirBase64(orden.getFirmaSolicitante()));
        datos.addProperty("firmaAutorizador",
                convertirBase64(orden.getFirmaAutorizador()));

        JsonArray documentosJson = new JsonArray();

        for (DocumentoRespaldo documento : documentos) {
            documentosJson.add(convertirDocumento(documento));
        }

        datos.add("documentos", documentosJson);

        return datos;
    }

    private static JsonObject convertirDocumento(
            DocumentoRespaldo documento) {

        JsonObject datos = new JsonObject();

        datos.addProperty("idDocumento", documento.getIdDocumento());
        datos.addProperty("idOrden", documento.getIdOrden());
        datos.addProperty("nombreArchivo", documento.getNombreArchivo());
        datos.addProperty("posicion", documento.getPosicion());
        datos.addProperty("hashDocumento",
                convertirBase64(documento.getHashDocumento()));

        return datos;
    }

    private static String convertirBase64(byte[] datos) {
        return datos == null ? null : Base64.getEncoder().encodeToString(datos);
    }
}