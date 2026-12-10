package securevault.serverproxy.server.seguridad;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public final class FirmaDigitalUtil {

    private static final String ALGORITMO_LLAVE = "RSA";
    private static final String ALGORITMO_HASH = "SHA-256";
    private static final String ALGORITMO_FIRMA = "SHA256withRSA";

    private static final int TAMANO_RSA_BITS = 2048;
    private static final int LONGITUD_FIRMA = 256;

    private FirmaDigitalUtil() {
    }

    public static byte[] calcularSha256(byte[] datos)
            throws GeneralSecurityException {

        if (datos == null || datos.length == 0) {
            throw new IllegalArgumentException(
                    "Los datos para calcular SHA-256 son obligatorios.");
        }

        MessageDigest resumen = MessageDigest.getInstance(ALGORITMO_HASH);

        return resumen.digest(datos);
    }

    public static boolean verificarFirma(
            byte[] datosCanonicos,
            byte[] firma,
            String clavePublica)
            throws GeneralSecurityException {

        if (datosCanonicos == null
                || datosCanonicos.length == 0
                || firma == null
                || firma.length != LONGITUD_FIRMA
                || clavePublica == null
                || clavePublica.trim().isEmpty()) {
            return false;
        }

        byte[] bytesClave;

        try {
            bytesClave = Base64.getDecoder().decode(clavePublica);
        } catch (IllegalArgumentException ex) {
            throw new GeneralSecurityException(
                    "La llave pública registrada es inválida.", ex);
        }

        X509EncodedKeySpec especificacion = new X509EncodedKeySpec(bytesClave);

        RSAPublicKey llavePublica = (RSAPublicKey) KeyFactory
                .getInstance(ALGORITMO_LLAVE)
                .generatePublic(especificacion);

        if (llavePublica.getModulus().bitLength() != TAMANO_RSA_BITS) {
            throw new GeneralSecurityException(
                    "Tamaño de llave RSA pública no permitido.");
        }

        Signature verificador = Signature.getInstance(ALGORITMO_FIRMA);

        verificador.initVerify(llavePublica);
        verificador.update(datosCanonicos);

        return verificador.verify(firma);
    }
}