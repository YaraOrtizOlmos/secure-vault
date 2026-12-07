package securevault.serverproxy.server.seguridad;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public final class PasswordHasher {
    private static final String ALGORITMO = "PBKDF2WithHmacSHA256";
    private static final int ITERACIONES = 600_000;
    private static final int LONGITUD_SALT = 16;
    private static final int LONGITUD_HASH = 32;
    private static final int LONGITUD_SALT_BASE64 = 24;
    private static final int LONGITUD_HASH_BASE64 = 44;
    private static final String PREFIJO = ALGORITMO + "$" + ITERACIONES + "$";
    private static final int FIN_SALT = PREFIJO.length() + LONGITUD_SALT_BASE64;
    private static final int LONGITUD_FORMATO = FIN_SALT + 1 + LONGITUD_HASH_BASE64;

    private final SecureRandom aleatorio = new SecureRandom();

    public PasswordHasher() {
    }

    public String generar(char[] contrasenia) {
        byte[] salt = null;
        byte[] hash = null;
        try {
            if (!esContraseniaValida(contrasenia)) {
                throw new IllegalArgumentException("La contraseña no es válida.");
            }
            salt = new byte[LONGITUD_SALT];
            aleatorio.nextBytes(salt);
            hash = derivar(contrasenia, salt);
            Base64.Encoder base64 = Base64.getEncoder();
            return PREFIJO + base64.encodeToString(salt) + "$" + base64.encodeToString(hash);
        } catch (ProviderException causa) {
            throw new IllegalStateException("No se pudo generar el salt de la contraseña.", causa);
        } finally {
            limpiar(contrasenia);
            limpiar(salt);
            limpiar(hash);
        }
    }

    public boolean verificar(char[] contrasenia, String hashAlmacenado) {
        byte[] salt = null;
        byte[] hashEsperado = null;
        byte[] hashDerivado = null;
        try {
            if (!esFormatoValido(hashAlmacenado) || !esContraseniaValida(contrasenia)) {
                return false;
            }

            String saltBase64 = hashAlmacenado.substring(PREFIJO.length(), FIN_SALT);
            String hashBase64 = hashAlmacenado.substring(FIN_SALT + 1);
            Base64.Decoder base64 = Base64.getDecoder();
            try {
                salt = base64.decode(saltBase64);
                hashEsperado = base64.decode(hashBase64);
            } catch (IllegalArgumentException causa) {
                return false;
            }

            Base64.Encoder codificador = Base64.getEncoder();
            if (salt.length != LONGITUD_SALT || hashEsperado.length != LONGITUD_HASH
                    || !saltBase64.equals(codificador.encodeToString(salt))
                    || !hashBase64.equals(codificador.encodeToString(hashEsperado))) {
                return false;
            }
            hashDerivado = derivar(contrasenia, salt);
            return MessageDigest.isEqual(hashEsperado, hashDerivado);
        } finally {
            limpiar(contrasenia);
            limpiar(salt);
            limpiar(hashEsperado);
            limpiar(hashDerivado);
        }
    }

    private static boolean esFormatoValido(String hashAlmacenado) {
        return hashAlmacenado != null
                && hashAlmacenado.length() == LONGITUD_FORMATO
                && hashAlmacenado.startsWith(PREFIJO)
                && hashAlmacenado.charAt(FIN_SALT) == '$';
    }

    private static boolean esContraseniaValida(char[] contrasenia) {
        if (contrasenia == null || contrasenia.length == 0) {
            return false;
        }
        for (int i = 0; i < contrasenia.length; i++) {
            char caracter = contrasenia[i];
            if (Character.isSurrogate(caracter)) {
                if (i + 1 == contrasenia.length
                        || !Character.isSurrogatePair(caracter, contrasenia[i + 1])) {
                    return false;
                }
                i++;
            }
        }
        return true;
    }

    private static byte[] derivar(char[] contrasenia, byte[] salt) {
        PBEKeySpec especificacion = new PBEKeySpec(
                contrasenia, salt, ITERACIONES, LONGITUD_HASH * Byte.SIZE);
        try {
            // SunJCE en Java 8u202 convierte los caracteres a UTF-8.
            SecretKeyFactory fabrica = SecretKeyFactory.getInstance(ALGORITMO);
            return fabrica.generateSecret(especificacion).getEncoded();
        } catch (GeneralSecurityException | ProviderException causa) {
            throw new IllegalStateException("No se pudo derivar el hash de la contraseña.", causa);
        } finally {
            especificacion.clearPassword();
        }
    }

    private static void limpiar(char[] datos) {
        if (datos != null) {
            Arrays.fill(datos, '\0');
        }
    }

    private static void limpiar(byte[] datos) {
        if (datos != null) {
            Arrays.fill(datos, (byte) 0);
        }
    }
}
