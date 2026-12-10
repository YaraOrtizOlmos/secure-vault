package securevault.serverproxy.server.seguridad;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import securevault.serverproxy.server.modelos.DocumentoRespaldo;
import securevault.serverproxy.server.modelos.EstadoOrden;

public final class DatosCanonicosFirma {

    private static final String CONTEXTO_ORDEN = "SECUREVAULT_ORDEN_V1";
    private static final String CONTEXTO_EVALUACION = "SECUREVAULT_EVALUACION_V1";
    private static final int LONGITUD_SHA256 = 32;

    private DatosCanonicosFirma() {
    }

    public static byte[] construirDatosOrden(
            int idSolicitante,
            String folio,
            long fechaRegistroEpochMillis,
            BigDecimal monto,
            String beneficiario,
            String descripcion,
            List<DocumentoRespaldo> documentos)
            throws IOException {

        String montoCanonico = monto
                .setScale(2, RoundingMode.UNNECESSARY).toPlainString();

        List<DocumentoRespaldo> documentosOrdenados = new ArrayList<>(documentos);

        documentosOrdenados.sort(
                Comparator.comparingInt(DocumentoRespaldo::getPosicion));

        ByteArrayOutputStream flujoBytes = new ByteArrayOutputStream();

        try (DataOutputStream salida = new DataOutputStream(flujoBytes)) {

            escribirTexto(salida, CONTEXTO_ORDEN);

            salida.writeInt(idSolicitante);
            escribirTexto(salida, folio);
            salida.writeLong(fechaRegistroEpochMillis);
            escribirTexto(salida, montoCanonico);
            escribirTexto(salida, beneficiario);
            escribirTexto(salida, descripcion);
            salida.writeInt(documentosOrdenados.size());

            for (DocumentoRespaldo documento : documentosOrdenados) {

                byte[] hashDocumento = documento.getHashDocumento();

                if (hashDocumento == null
                        || hashDocumento.length != LONGITUD_SHA256) {
                    throw new IllegalArgumentException(
                            "El hash del documento es inválido.");
                }

                salida.writeInt(documento.getPosicion());
                escribirTexto(salida, documento.getNombreArchivo());
                salida.write(hashDocumento);
            }

            salida.flush();
        }

        return flujoBytes.toByteArray();
    }

    public static byte[] construirDatosEvaluacion(
            int idAutorizador,
            int idOrden,
            String folio,
            byte[] hashOrdenCanonica,
            byte[] firmaSolicitante,
            EstadoOrden decision,
            long fechaEvaluacionEpochMillis)
            throws IOException {

        if (hashOrdenCanonica == null
                || hashOrdenCanonica.length != LONGITUD_SHA256
                || firmaSolicitante == null
                || firmaSolicitante.length == 0) {
            throw new IllegalArgumentException(
                    "Los datos de integridad de la orden son inválidos.");
        }

        if (decision != EstadoOrden.APROBADA && decision != EstadoOrden.RECHAZADA) {
            throw new IllegalArgumentException(
                    "La decisión de evaluación es inválida.");
        }

        ByteArrayOutputStream flujoBytes = new ByteArrayOutputStream();

        try (DataOutputStream salida = new DataOutputStream(flujoBytes)) {

            escribirTexto(salida, CONTEXTO_EVALUACION);

            salida.writeInt(idAutorizador);
            salida.writeInt(idOrden);
            escribirTexto(salida, folio);
            salida.write(hashOrdenCanonica);

            escribirBytesConLongitud(salida, firmaSolicitante);
            
            escribirTexto(salida, decision.name());
            salida.writeLong(fechaEvaluacionEpochMillis);

            salida.flush();
        }

        return flujoBytes.toByteArray();
    }

    private static void escribirTexto(
            DataOutputStream salida, String texto) throws IOException {

        byte[] bytes = texto.getBytes(StandardCharsets.UTF_8);

        salida.writeInt(bytes.length);
        salida.write(bytes);
    }

    private static void escribirBytesConLongitud(
            DataOutputStream salida, byte[] datos) throws IOException {

        salida.writeInt(datos.length);
        salida.write(datos);
    }
}