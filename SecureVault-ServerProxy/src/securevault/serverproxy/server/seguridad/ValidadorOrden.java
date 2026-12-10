package securevault.serverproxy.server.seguridad;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import securevault.serverproxy.server.modelos.DocumentoRespaldo;

public final class ValidadorOrden {

    private static final int MAXIMO_DOCUMENTOS = 5;
    private static final int MAXIMO_BYTES_DOCUMENTO = 5 * 1024 * 1024;
    private static final BigDecimal MONTO_MINIMO = new BigDecimal("1.00");
    private static final BigDecimal MONTO_MAXIMO = new BigDecimal("9999999.00");
    private static final int MAXIMO_BYTES_MONTO = 100;
    private static final int MAXIMO_CARACTERES_BENEFICIARIO = 150;
    private static final int MAXIMO_CARACTERES_DESCRIPCION = 500;
    private static final int MAXIMO_BYTES_BENEFICIARIO = 996;
    private static final int MAXIMO_BYTES_DESCRIPCION = 65507;
    private static final int MAXIMO_CARACTERES_NOMBRE = 255;
    private static final int LONGITUD_FIRMA_RSA = 256;

    private ValidadorOrden() {
    }

    public static boolean sonDatosValidos(
            BigDecimal monto,
            String beneficiario,
            String descripcion) {

        return esMontoValido(monto)
                && esTextoValido(beneficiario, MAXIMO_CARACTERES_BENEFICIARIO,
                        MAXIMO_BYTES_BENEFICIARIO)
                && esTextoValido(descripcion, MAXIMO_CARACTERES_DESCRIPCION,
                        MAXIMO_BYTES_DESCRIPCION);
    }

    public static boolean sonDocumentosValidos(List<DocumentoRespaldo> documentos) {
        if (documentos == null
                || documentos.isEmpty()
                || documentos.size() > MAXIMO_DOCUMENTOS) {
            return false;
        }

        boolean[] posiciones = new boolean[documentos.size()];

        for (DocumentoRespaldo documento : documentos) {
            if (documento == null) {
                return false;
            }

            int posicion = documento.getPosicion();

            if (posicion < 1
                    || posicion > documentos.size()
                    || posiciones[posicion - 1]) {
                return false;
            }

            if (!esDocumentoValido(
                    documento.getNombreArchivo(),
                    documento.getArchivo())) {
                return false;
            }

            posiciones[posicion - 1] = true;
        }

        return true;
    }

    public static boolean esFirmaValida(byte[] firma) {
        return firma != null && firma.length == LONGITUD_FIRMA_RSA;
    }

    private static boolean esMontoValido(BigDecimal monto) {
        if (monto == null
                || monto.precision() > MAXIMO_BYTES_MONTO
                || monto.scale() < -MAXIMO_BYTES_MONTO
                || monto.scale() > MAXIMO_BYTES_MONTO
                || monto.compareTo(MONTO_MINIMO) < 0
                || monto.compareTo(MONTO_MAXIMO) > 0) {
            return false;
        }

        try {
            String montoCanonico = monto
                    .setScale(2, RoundingMode.UNNECESSARY).toPlainString();
            return montoCanonico.length() <= MAXIMO_BYTES_MONTO;
        } catch (ArithmeticException ex) {
            return false;
        }
    }

    private static boolean esTextoValido(
            String texto, int maximoCaracteres, int maximoBytes) {
        return texto != null
                && !texto.trim().isEmpty()
                && texto.codePointCount(0, texto.length()) <= maximoCaracteres
                && texto.getBytes(StandardCharsets.UTF_8).length <= maximoBytes;
    }

    private static boolean esDocumentoValido(String nombreArchivo, byte[] archivo) {
        if (!esNombreArchivoValido(nombreArchivo)
                || archivo == null
                || archivo.length == 0
                || archivo.length > MAXIMO_BYTES_DOCUMENTO) {
            return false;
        }

        String nombre = nombreArchivo.toLowerCase(Locale.ROOT);

        if (nombre.endsWith(".pdf")) {
            return coincideCabecera(archivo, 0x25, 0x50, 0x44, 0x46, 0x2D);
        }

        if (nombre.endsWith(".jpg")|| nombre.endsWith(".jpeg")) {
            return coincideCabecera(archivo, 0xFF, 0xD8, 0xFF);
        }

        if (nombre.endsWith(".png")) {
            return coincideCabecera(archivo, 0x89, 0x50, 0x4E, 0x47,
                    0x0D, 0x0A, 0x1A, 0x0A);
        }

        return false;
    }

    private static boolean esNombreArchivoValido(String nombreArchivo) {
        return nombreArchivo != null
                && !nombreArchivo.trim().isEmpty()
                && nombreArchivo.codePointCount(0, nombreArchivo.length())
                    <= MAXIMO_CARACTERES_NOMBRE
                && !nombreArchivo.contains("/")
                && !nombreArchivo.contains("\\")
                && !nombreArchivo.contains(":")
                && !nombreArchivo.codePoints().anyMatch(Character::isISOControl);
    }

    private static boolean coincideCabecera(byte[] archivo, int... cabecera) {
        if (archivo.length < cabecera.length) {
            return false;
        }

        for (int i = 0; i < cabecera.length; i++) {
            if ((archivo[i] & 0xFF) != cabecera[i]) {
                return false;
            }
        }
        return true;
    }
}
