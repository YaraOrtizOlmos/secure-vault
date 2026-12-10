package securevault.serverproxy.server.seguridad;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class CifradoDatosUtil {

    private static final String VARIABLE_LLAVE = "SECUREVAULT_DATA_KEY";

    private static final String ALGORITMO = "AES";
    private static final String TRANSFORMACION = "AES/GCM/NoPadding";

    private static final int LONGITUD_LLAVE = 16;
    private static final int LONGITUD_IV = 12;
    private static final int LONGITUD_ETIQUETA_BITS = 128;
    private static final int LONGITUD_ETIQUETA_BYTES = 16;

    private final SecretKeySpec llave;
    private final SecureRandom generadorAleatorio;

    public CifradoDatosUtil() {
        this.llave = obtenerLlave();
        this.generadorAleatorio = new SecureRandom();
    }

    public byte[] cifrar(byte[] datos, byte[] contexto)
            throws GeneralSecurityException {

        if (datos == null || contexto == null
                || contexto.length == 0) {
            throw new IllegalArgumentException(
                    "Los datos y su contexto son obligatorios.");
        }

        byte[] iv = new byte[LONGITUD_IV];
        generadorAleatorio.nextBytes(iv);

        Cipher cifrador = Cipher.getInstance(TRANSFORMACION);

        GCMParameterSpec parametros = new GCMParameterSpec(
                LONGITUD_ETIQUETA_BITS, iv);

        cifrador.init(Cipher.ENCRYPT_MODE, llave, parametros);
        cifrador.updateAAD(contexto);

        byte[] datosCifrados = cifrador.doFinal(datos);

        return ByteBuffer
                .allocate(iv.length + datosCifrados.length)
                .put(iv)
                .put(datosCifrados)
                .array();
    }

    public byte[] descifrar(byte[] datosCifrados, byte[] contexto)
            throws GeneralSecurityException {

        if (datosCifrados == null
                || datosCifrados.length < LONGITUD_IV + LONGITUD_ETIQUETA_BYTES
                || contexto == null
                || contexto.length == 0) {
            throw new IllegalArgumentException(
                    "Los datos cifrados o su contexto son inválidos.");
        }

        byte[] iv = Arrays.copyOfRange(datosCifrados, 0, LONGITUD_IV);

        Cipher descifrador = Cipher.getInstance(TRANSFORMACION);

        GCMParameterSpec parametros = new GCMParameterSpec(
                LONGITUD_ETIQUETA_BITS, iv);

        descifrador.init(Cipher.DECRYPT_MODE, llave, parametros);
        descifrador.updateAAD(contexto);

        return descifrador.doFinal(
                datosCifrados,
                LONGITUD_IV,
                datosCifrados.length - LONGITUD_IV);
    }

    private SecretKeySpec obtenerLlave() {

        String valor = System.getenv(VARIABLE_LLAVE);

        if (valor == null || valor.trim().isEmpty()) {
            throw new IllegalStateException(
                    "La llave de cifrado de datos no está configurada.");
        }

        byte[] bytesLlave;

        try {
            bytesLlave = Base64.getDecoder().decode(valor);
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException(
                    "La configuración de la llave de datos es inválida.",
                    ex);
        }

        try {
            if (bytesLlave.length != LONGITUD_LLAVE) {
                throw new IllegalStateException(
                        "La llave de datos debe tener 128 bits.");
            }

            return new SecretKeySpec(bytesLlave, ALGORITMO);
        } finally {
            Arrays.fill(bytesLlave, (byte) 0);
        }
    }
}