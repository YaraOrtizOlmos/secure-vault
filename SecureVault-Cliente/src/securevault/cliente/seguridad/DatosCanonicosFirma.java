package securevault.cliente.seguridad;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import securevault.cliente.modelos.DocumentoRespaldoDTO;
import securevault.cliente.modelos.OrdenFinancieraDTO;
import securevault.cliente.modelos.PreparacionEvaluacionDTO;
import securevault.cliente.modelos.UsuarioDTO;

/**
 *
 * @author sebas
 */
public class DatosCanonicosFirma {
    
    private static final String CONTEXTO_ORDEN = "SECUREVAULT_ORDEN_V1";
    private static final String CONTEXTO_EVALUACION = "SECUREVAULT_EVALUACION_V1";
    private static final int LONGITUD_SHA256 = 32;

    private DatosCanonicosFirma() {}

    public static byte[] construirDatosOrden(OrdenFinancieraDTO orden) throws IOException {
        if (orden == null
                || orden.getFolio() == null
                || orden.getMonto() == null
                || orden.getBeneficiario() == null
                || orden.getDescripcion() == null
                || orden.getDocumentos() == null
                || orden.getDocumentos().isEmpty()) {
            throw new IllegalArgumentException("Faltan datos obligatorios para construir la orden canónica.");
        }

        // UNNECESSARY rechaza montos con mas de 2 decimales para evitar redondeos silenciosos
        String montoCanonico = orden.getMonto()
                .setScale(2, RoundingMode.UNNECESSARY)
                .toPlainString();

        // Se ordena la lista por programación defensiva, asi aseguramos que se ordene por cualquier alteración, 
        // por ejemplo que el usuario haya decidido quitar un archivo.
        List<DocumentoRespaldoDTO> documentosOrdenados = new ArrayList<>(orden.getDocumentos());
        documentosOrdenados.sort(Comparator.comparingInt(DocumentoRespaldoDTO::getPosicion));

        ByteArrayOutputStream flujoBytes = new ByteArrayOutputStream();
        try (DataOutputStream salida = new DataOutputStream(flujoBytes)) {
            escribirTexto(salida, CONTEXTO_ORDEN);
            salida.writeInt(orden.getIdSolicitante());
            escribirTexto(salida, orden.getFolio());
            salida.writeLong(orden.getFechaRegistroEpochMillis());
            escribirTexto(salida, montoCanonico);
            escribirTexto(salida, orden.getBeneficiario());
            escribirTexto(salida, orden.getDescripcion());
            salida.writeInt(documentosOrdenados.size());

            for (DocumentoRespaldoDTO doc : documentosOrdenados) {
                if (doc == null || doc.getNombreArchivo() == null || doc.getHashDocumento() == null
                        || doc.getHashDocumento().length != LONGITUD_SHA256) {
                    throw new IllegalArgumentException("Documento inválido o sin hash SHA-256 de 32 bytes.");
                }
                salida.writeInt(doc.getPosicion());
                escribirTexto(salida, doc.getNombreArchivo());
                salida.write(doc.getHashDocumento());
            }
            salida.flush();
        }
        return flujoBytes.toByteArray();
    }

    public static byte[] construirDatosEvaluacion(
            UsuarioDTO autorizador,
            OrdenFinancieraDTO orden,
            PreparacionEvaluacionDTO preparacion,
            byte[] hashOrdenCanonica) throws IOException {

        if (autorizador == null || orden == null || preparacion == null) {
            throw new IllegalArgumentException("El autorizador, la orden y la preparación son obligatorios.");
        }
        if (orden.getIdOrden() != preparacion.getIdOrden()) {
            throw new IllegalArgumentException("La preparación no corresponde a la orden indicada.");
        }
        if (orden.getFolio() == null
                || orden.getFirmaSolicitante() == null
                || orden.getFirmaSolicitante().length == 0
                || hashOrdenCanonica == null
                || hashOrdenCanonica.length != LONGITUD_SHA256) {
            throw new IllegalArgumentException("Faltan datos de integridad para construir la evaluación canónica.");
        }

        String decision = preparacion.getDecision();
        if (!"APROBADA".equals(decision) && !"RECHAZADA".equals(decision)) {
            throw new IllegalArgumentException("La decisión debe ser exactamente APROBADA o RECHAZADA.");
        }

        ByteArrayOutputStream flujoBytes = new ByteArrayOutputStream();
        try (DataOutputStream salida = new DataOutputStream(flujoBytes)) {
            escribirTexto(salida, CONTEXTO_EVALUACION);
            salida.writeInt(autorizador.getIdUsuario());
            salida.writeInt(orden.getIdOrden());
            escribirTexto(salida, orden.getFolio());
            salida.write(hashOrdenCanonica);
            escribirBytesConLongitud(salida, orden.getFirmaSolicitante());
            escribirTexto(salida, decision);
            salida.writeLong(preparacion.getFechaEvaluacionEpochMillis());
            salida.flush();
        }
        return flujoBytes.toByteArray();
    }

    // Se evita writeUTF() porque usa Modified UTF-8 y prefijo de 2 bytes incompatible con el contrato acordado
    private static void escribirTexto(DataOutputStream salida, String texto) throws IOException {
        byte[] bytes = texto.getBytes(StandardCharsets.UTF_8);
        salida.writeInt(bytes.length);
        salida.write(bytes);
    }

    private static void escribirBytesConLongitud(DataOutputStream salida, byte[] datos) throws IOException {
        salida.writeInt(datos.length);
        salida.write(datos);
    }
    
}
