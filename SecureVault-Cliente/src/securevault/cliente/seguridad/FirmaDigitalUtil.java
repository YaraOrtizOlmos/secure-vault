package securevault.cliente.seguridad;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;

/**
 *
 * @author sebas
 */
public class FirmaDigitalUtil {
    
    private static final String ALGORITMO_LLAVE = "RSA";
    private static final String ALGORITMO_HASH = "SHA-256";
    private static final String ALGORITMO_FIRMA = "SHA256withRSA";
    private static final int TAMANO_RSA_BITS = 2048;

    private FirmaDigitalUtil() {}

    public static byte[] calcularSha256(byte[] datos) throws GeneralSecurityException {
        if (datos == null || datos.length == 0) {
            throw new IllegalArgumentException(
                    "Los datos para calcular SHA-256 son obligatorios.");
        }

        MessageDigest resumen = MessageDigest.getInstance(ALGORITMO_HASH);
        return resumen.digest(datos);
    }

    public static byte[] firmar(byte[] datosCanonicos, String nombreUsuario)
            throws IOException, GeneralSecurityException {

        if (datosCanonicos == null || datosCanonicos.length == 0) {
            throw new IllegalArgumentException(
                    "Los datos canónicos para firmar son obligatorios.");
        }
        if (nombreUsuario == null || nombreUsuario.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "El nombre de usuario es obligatorio para firmar.");
        }

        byte[] bytesArchivo = ConfiguracionCliente.obtenerBytesClavePrivadaUsuario(
                nombreUsuario);
        if (bytesArchivo == null || bytesArchivo.length == 0) {
            throw new GeneralSecurityException("La llave privada del usuario está vacía.");
        }

        byte[] claveConsumida = null;

        // Se encapsula la llave para asegurar el borrado inmediato de ambos arreglos en memoria
        try (CredencialReadOnce credencialClave = new CredencialReadOnce(bytesArchivo)) {
            Arrays.fill(bytesArchivo, (byte) 0);
            claveConsumida = credencialClave.consumirBytes();

            PKCS8EncodedKeySpec especificacion = new PKCS8EncodedKeySpec(claveConsumida);
            RSAPrivateKey llavePrivada = (RSAPrivateKey) KeyFactory
                    .getInstance(ALGORITMO_LLAVE)
                    .generatePrivate(especificacion);

            if (llavePrivada.getModulus().bitLength() != TAMANO_RSA_BITS) {
                throw new GeneralSecurityException(
                        "Tamaño de llave RSA privada no permitido.");
            }

            Signature firmador = Signature.getInstance(ALGORITMO_FIRMA);
            firmador.initSign(llavePrivada);
            firmador.update(datosCanonicos);
            return firmador.sign();
        } finally {
            Arrays.fill(bytesArchivo, (byte) 0);
            if (claveConsumida != null) {
                Arrays.fill(claveConsumida, (byte) 0);
            }
        }
    }
    
}
